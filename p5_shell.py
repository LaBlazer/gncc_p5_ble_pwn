#!/usr/bin/env python3
"""GNCC P5 (model GP5_A10S14A5, firmware 10.1.52): run shell commands on the camera over BLE.

Each pairing message overflows the parser's return address into the camera's token buffer, where a few
Thumb instructions call system(<SSID>) and then return to the worker loop.  So:
  * the Wi-Fi SSID field of the message is the shell command (<= 32 characters, no NUL, no '"}');
  * the password and token fields are the same for every command and are sent once per connection;
  * the camera is ready for the next command as soon as the previous one has finished.

Feedback channel: Wi-Fi list requests are served by the very thread that runs the commands.  It only
answers once the current command is finished, so "time until the Wi-Fi list arrives" tells how long a
command ran.  That makes  `<something true> && sleep 8`  a yes/no oracle.  (This BusyBox has no `test`
command - use [ ... ].)

Files for the camera are written in 16-character pieces ("echo '...' >>/tmp/x", newlines encoded as
'~') and converted in one go with sed, so no shell-level line continuation is needed.

usage:
  python p5_shell.py list                      just ask for the Wi-Fi list, timed (is the worker alive?)
  python p5_shell.py run "cmd 1" "cmd 2" ...   run commands, then time a Wi-Fi list request
  python p5_shell.py batch file.txt            batch file (see below)
  python p5_shell.py check file.txt            validate a batch file only (no Bluetooth)
  python p5_shell.py ap                        start the one-shot agent: hotspot "p5" + root telnet

batch file:  '# comment'  |  a plain line = a command  |  '? snippet' = yes/no query
             (TRUE if the worker then stays busy ~8 s, e.g. "[ -f /x ] && sleep 8")  |
             ':script PATH' ... ':end' = write the lines in between to PATH on the camera.
"""
import asyncio
import sys
import time

import p5_ble as base
import gncc_p5_arm as p

GAP = 1.7                 # seconds between "apply" and the next SSID (the worker polls every 1 s)
FIRST_SETTLE = 3.0        # first message of a session: let the instructions reach memory
TRUE_IF_BUSY = 12.0      # seconds; an idle worker answers in 2-7 s (a Wi-Fi scan can be slow), one busy
                         # with "sleep 20" in ~22-27 s.  Query snippets must sleep ~20 s.
NEWLINE_MARK = '~'


def check(cmd: str) -> bytes:
    ssid = cmd.encode('latin1')
    if len(ssid) > 32 or b'\x00' in ssid or b'"}' in ssid:
        raise SystemExit('command must be <= 32 characters and must not contain NUL or "\\"}": %r (%d)'
                         % (cmd, len(ssid)))
    if any(m in ssid for m in (b',"p":"', b',"t":"')):
        raise SystemExit('command must not contain the marker strings ,"p":" or ,"t":" : %r' % cmd)
    return ssid


def sq(s: str) -> str:
    """Quote s for the camera's shell."""
    return "'" + s.replace("'", "'\\''") + "'"


def write_file(path: str, text: str) -> list:
    """Commands that create `path` on the camera with `text` in it.

    Newlines travel as '~' and backslashes as '@'; one sed pass turns both into the real characters.
    (Neither '~' nor '@' may be used literally in `text`.)
    """
    if NEWLINE_MARK in text or '@' in text:
        raise SystemExit('script text must not contain %r or @' % NEWLINE_MARK)
    if not text.endswith('\n'):
        text += '\n'
    data = text.replace('\\', '@').replace('\n', NEWLINE_MARK)
    cmds, redirect, i = ['rm -f ' + path], '>' + path, 0
    while i < len(data):
        for n in range(min(len(data) - i, 24), 0, -1):
            chunk = data[i:i + n]
            cmd = 'echo -n ' + sq(chunk) + ' ' + redirect      # -n: no newline after the piece
            # the next piece must not start with '-': echo would take that for an option
            if len(cmd.encode('latin1')) <= 32 and '"}' not in cmd and data[i + n:i + n + 1] != '-':
                cmds.append(cmd)
                i += n
                redirect = '>>' + path
                break
        else:
            raise SystemExit('cannot split script text at %r' % data[i:i + 12])
    cmds.append("sed -i 's/%s/\\n/g' %s" % (NEWLINE_MARK, path))
    if '@' in data:
        cmds.append("sed -i 's/@/\\\\/g' %s" % path)
    return cmds


def read_plan(files) -> list:
    """Batch file -> [('c', command) | ('q', snippet)], in order."""
    plan, script = [], None
    for f in files:
        for line in open(f, encoding='utf-8-sig'):
            line = line.rstrip('\r\n')
            if script is not None:
                if line.strip() == ':end':
                    plan += [('c', c) for c in write_file(script, ''.join(script_lines))]
                    script = None
                else:
                    script_lines.append(line + '\n')
                continue
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            if line.startswith(':script '):
                script, script_lines = line.split(None, 1)[1].strip(), []
            elif line.startswith('? '):
                plan.append(('q', line[2:].strip()))
            else:
                plan.append(('c', line.strip()))
    if script is not None:
        raise SystemExit('missing :end for %s' % script)
    return plan


class Shell:
    def __init__(self, addr: str = ''):
        self.cam = None
        self.addr = addr or base.resolve_addr()
        self.count = 0
        self.fields_sent = False

    async def __aenter__(self):
        self.cam = await base.Camera(self.addr).__aenter__()
        return self

    async def __aexit__(self, *exc):
        await self.cam.__aexit__(*exc)

    async def reconnect(self, seconds: float = 90.0):
        """Close and re-open the link (the Wi-Fi side sometimes drops it).  Fields are re-sent afterwards."""
        cam, self.cam = self.cam, None
        if cam is not None:
            try:
                await cam.__aexit__()
            except Exception:  # noqa: BLE001
                pass
        self.fields_sent = False
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                self.cam = await base.Camera(self.addr).__aenter__()
                print('  [%s] reconnected' % time.strftime('%H:%M:%S'), flush=True)
                return
            except Exception:  # noqa: BLE001
                await asyncio.sleep(3)
        raise ConnectionError('could not reconnect to the camera')

    async def cmd(self, command: str, wait: float = GAP, full: bool = False):
        """Hand one shell command to the camera (returns once it has certainly been taken, or sooner)."""
        ssid = check(command)
        _s, pwd, token = p.build(command, p.TOKEN_BUF | 1)
        if self.cam is None or self.cam.drop_time:
            await self.reconnect()
        cam = self.cam
        if cam.drop_time:
            raise ConnectionError('link dropped by the camera')
        if full or not self.fields_sent:
            await cam.send(base.SUB_SSID, ssid)
            await cam.send(base.SUB_PWD, pwd)
            await cam.send(base.SUB_TOKEN, token)
            await asyncio.sleep(FIRST_SETTLE if self.count == 0 else 0.3)
            self.fields_sent = True
        else:
            await cam.send(base.SUB_SSID, ssid)
        if cam.drop_time:
            raise ConnectionError('link dropped by the camera')
        await cam.send(base.SUB_APPLY, b'\x01')
        self.count += 1
        print('  [%s] #%d  %r' % (time.strftime('%H:%M:%S'), self.count, command), flush=True)
        await asyncio.sleep(wait)

    async def list_latency(self, timeout: float = 40.0) -> float:
        """Ask for the Wi-Fi list; return seconds until the first real list frame or the end marker
        (inf = none within timeout)."""
        cam = self.cam
        quiet = time.monotonic()                          # let a previous list finish first: its trailing
        while time.monotonic() - quiet < 1.2:             # frames would otherwise count as this answer
            n = len(cam.rx)
            await asyncio.sleep(0.25)
            if len(cam.rx) != n:
                quiet = time.monotonic()
        n0 = len(cam.rx)
        await cam.send(base.SUB_AP_LIST, b'\x01', ack=True)
        t = time.monotonic()
        while time.monotonic() - t < timeout and not cam.drop_time:
            await asyncio.sleep(0.25)
            if list_frames(cam.rx[n0:]):
                return time.monotonic() - t
        if cam.drop_time:
            raise ConnectionError('link dropped during the Wi-Fi list request')
        return float('inf')


def list_frames(msgs):
    """Wi-Fi list frames that are not the immediate acknowledgement (payload 00 00)."""
    return [d for _t, d in msgs if len(d) >= 9 and d[4] == base.SUB_AP_LIST
            and (d[3] > 2 or bytes(d[7:9]) == b'\x0a\x0a')]


WPA_CONF = """ctrl_interface=/var/run/wpa_supplicant
network={
    ssid="p5"
    scan_ssid=1
    key_mgmt=NONE
    mode=2
    frequency=2437
}
"""

DHCP_CONF = """start 192.168.1.2
end 192.168.1.9
interface wlan0
opt router 192.168.1.1
opt subnet 255.255.255.0
opt lease 120
"""

# The one-shot agent.  Launched with a single message, it keeps the hotspot, the addresses, the DHCP
# server and telnet alive whatever the camera application does:
#  * wpa_supplicant is run from a copy called /tmp/W, so the app's "killall wpa_supplicant" misses it;
#  * every time it dies, the kernel log tail is kept in /tmp/d1 .. /tmp/d3;
#  * udhcpd runs as "busybox udhcpd", likewise not matching "killall udhcpd";
#  * the interface gets 192.168.1.1 and (as a fallback if DHCP should fail) 169.254.1.1;
#  * a second loop kills any "iwlist" older than 5 s, so the worker thread can never hang in a scan.
AGENT = """cp /app/bin/wpa_supplicant /tmp/W
mkdir -p /var/lib/misc
: >/var/lib/misc/udhcpd.leases
(while true; do sleep 5; killall iwlist; done) >/dev/null 2>&1 &
n=0
while true; do
if ! kill -0 $(cat /tmp/W.pid 2>/dev/null) 2>/dev/null; then
if [ -s /tmp/W.pid ]; then
n=$((n+1))
if [ $n -le 3 ]; then
{ date; uptime; dmesg | tail -n 14; } >/tmp/d$n
fi
rm -f /tmp/W.pid
fi
ifconfig wlan0 up
/tmp/W -q -iwlan0 -c/tmp/c -f/tmp/w -P/tmp/W.pid &
sleep 4
fi
ifconfig wlan0 | grep -q 192.168.1 || ifconfig wlan0 192.168.1.1
ifconfig wlan0 | grep -q 169.254.1 || ifconfig wlan0:1 169.254.1.1
ps | grep -q [u]dhcpd || /bin/busybox udhcpd /tmp/u
ps | grep -q [t]elnetd || telnetd -l /bin/sh
sleep 2
done
"""

AP_PLAN = ([('c', c) for c in write_file('/tmp/c', WPA_CONF) + write_file('/tmp/u', DHCP_CONF)
            + write_file('/tmp/a', AGENT)] + [('c', 'sh /tmp/a >/tmp/l 2>&1 &')])


async def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else 'list'
    args = sys.argv[2:]
    addr = ''
    if '--addr' in args:
        i = args.index('--addr')
        addr = args[i + 1] if i + 1 < len(args) else ''
        del args[i:i + 2]
    base_addr = addr
    plan = []
    if mode in ('batch', 'check'):
        plan = read_plan(args)
    elif mode == 'ap':
        plan = AP_PLAN
    elif mode == 'run':
        plan = [('c', c) for c in args]
    for kind, s in plan:                                  # validate everything before touching the camera
        check(s)
    if mode == 'check':
        for kind, s in plan:
            print('ok(%2d) %s%s' % (len(s.encode('latin1')), '? ' if kind == 'q' else '', s))
        print('%d line(s) valid' % len(plan))
        return 0

    if mode in ('prime', 'join'):             # one ordinary pairing message: makes the camera run its
        brief = '--brief' in args                 # own Wi-Fi flow (the normal way) and load its driver
        args = [a for a in args if a != '--brief']
        ssid = b'abc' if mode == 'prime' else args[0].encode()      # own Wi-Fi flow (the normal way)
        pwd = b'12345678' if mode == 'prime' else args[1].encode()
        async with Shell(base_addr) as sh:
            cam = sh.cam
            for sub, data in ((base.SUB_SSID, ssid), (base.SUB_PWD, pwd), (base.SUB_TOKEN, b'a:b')):
                await cam.send(sub, data)
            await asyncio.sleep(1.0)
            await cam.send(base.SUB_APPLY, b'\x01')
            t0 = time.monotonic()
            print('[%s] pairing message sent (ssid=%r); waiting for the camera ...'
                  % (time.strftime('%H:%M:%S'), ssid.decode('latin1')), flush=True)
            seen = 0
            while time.monotonic() - t0 < (4 if brief else 150) and not cam.drop_time:
                await asyncio.sleep(0.5)
                for tt, d in cam.rx[seen:]:
                    text = ''.join(chr(c) if 32 <= c < 127 else '.' for c in d[7:])
                    print('  [%s] +%.0f s  %s' % (time.strftime('%H:%M:%S'), tt - t0, text[:300]), flush=True)
                seen = len(cam.rx)
            print('  (end; link %s)' % ('dropped' if cam.drop_time else 'up'))
            return 0

    async with Shell(base_addr) as sh:
        print('connected to', sh.addr, flush=True)
        if mode == 'list':
            t = await sh.list_latency()
            print('Wi-Fi list answered after %.1f s' % t if t < float('inf')
                  else 'no Wi-Fi list within 40 s - the worker is not in its loop')
            return 0
        for kind, s in plan:
            for attempt in range(5):
                try:
                    await sh.cmd(s)
                    if kind == 'q':
                        t = await sh.list_latency()
                        print('%-52s %s  (%.1f s)' % (s, 'TRUE' if t >= TRUE_IF_BUSY else 'FALSE', t),
                              flush=True)
                    break
                except ConnectionError:
                    print('  [%s] link dropped; reconnecting ...' % time.strftime('%H:%M:%S'), flush=True)
                    await sh.reconnect()
            else:
                print('  giving up on %r' % s)
                return 1
        if mode == 'run':
            t = await sh.list_latency()
            print('Wi-Fi list answered after %.1f s  (idle reference: ~2.5 s)' % t)
    return 0


if __name__ == '__main__':
    sys.exit(asyncio.run(main()))
