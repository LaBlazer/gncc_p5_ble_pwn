#!/usr/bin/env python3
"""Telnet client for the camera: run commands on its root shell, or hand the terminal over to it.

The camera's hotspot may be its own ("p5", open) or any network it joined; this module is used by
the TUI and can also be run directly:

  python p5_telnet.py                      join "p5" on "Wi-Fi 2" and print an overview
  python p5_telnet.py "cmd" "cmd" ...      join and run these shell commands
  python p5_telnet.py -f file.txt          run the commands in a file ('#' = comment)
  python p5_telnet.py --host 192.168.1.1   skip joining; use this address directly
  options: --iface --profile --target --port --wait

  from p5_telnet import interactive; interactive('192.168.1.1')   # raw shell, Ctrl-] leaves
"""
import socket
import subprocess
import sys
import time

IFACE = 'Wi-Fi'
PROFILE = 'p5'
PORT = 23
TARGETS = ['192.168.1.1', '169.254.1.1']     # the keeper configures both addresses on wlan0
MARK = '__END_"OF"__'                         # the shell prints __END_OF__; the echoed command differs


def ps(cmd: str, timeout: float = 25) -> str:
    r = subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, text=True,
                       timeout=timeout)
    return r.stdout.strip()


def join() -> None:
    subprocess.run('netsh wlan connect name="%s" interface="%s"' % (PROFILE, IFACE), shell=True,
                   capture_output=True, timeout=30)


def adapter() -> tuple:
    """(status, [ipv4 addresses]) of the adapter in IFACE."""
    status = ps("(Get-NetAdapter -Name '%s').Status" % IFACE)
    ips = ps("(Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv4 -ErrorAction SilentlyContinue)"
             ".IPAddress" % IFACE).split()
    return status, ips


class Telnet:
    IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251

    def __init__(self, host: str, port: int = 23):
        self.s = socket.create_connection((host, port), timeout=10)
        self.s.settimeout(2.0)
        self.buf = b''

    def _recv(self, timeout: float) -> bytes:
        self.s.settimeout(timeout)
        try:
            data = self.s.recv(4096)
        except socket.timeout:
            return b''
        if not data:
            raise ConnectionError('connection closed by the camera')
        self.buf += data
        out, i = bytearray(), 0
        b = self.buf
        while i < len(b):
            if b[i] != self.IAC:
                out.append(b[i])
                i += 1
                continue
            if i + 1 >= len(b):
                break                                   # incomplete sequence: keep it for later
            c = b[i + 1]
            if c in (self.WILL, self.DO, self.DONT, self.WONT):
                if i + 2 >= len(b):
                    break
                reply = {self.WILL: self.DONT, self.DO: self.WONT, self.DONT: self.WONT, self.WONT: self.DONT}[c]
                self.s.sendall(bytes((self.IAC, reply, b[i + 2])))
                i += 3
            elif c == self.IAC:
                out.append(self.IAC)
                i += 2
            else:
                i += 2                                   # NOP, GA, ... : ignore
        self.buf = bytes(b[i:])
        return bytes(out)

    def settle(self, quiet: float = 1.0, limit: float = 6.0):
        """Read and discard until `quiet` seconds pass without data (shell banner, prompt)."""
        end, last = time.monotonic() + limit, time.monotonic()
        while time.monotonic() < end and time.monotonic() - last < quiet:
            if self._recv(0.5):
                last = time.monotonic()

    def run_raw(self, text: str, cmd: str = 'cat > /tmp/.heredoc', marker: str = '__RAW_END__',
                timeout: float = 120.0) -> str:
        """Feed a here-document to the camera (used to write whole files)."""
        self.settle(0.4, 2.0)
        payload = ("%s <<'KEOF'\n%s%sKEOF\n" % (cmd, text, '' if text.endswith('\n') else '\n'))
        self.s.sendall((payload + 'echo ' + marker + '\n').encode('latin1'))
        text_out, last = '', time.monotonic()
        while time.monotonic() - last < timeout:
            chunk = self._recv(1.0)
            if chunk:
                text_out += chunk.decode('latin1')
                last = time.monotonic()
                if marker in text_out.replace('\r', ''):
                    break
        return text_out

    def run(self, cmd: str, timeout: float = 30.0) -> str:
        """Run one command and return its output: everything between the echoed command line and the
        end marker the command prints."""
        self.settle(0.4, 2.0)
        self.s.sendall((cmd + '; echo ' + MARK + '\n').encode('latin1'))
        text, last, lines, found = '', time.monotonic(), [], False
        while time.monotonic() - last < timeout:
            chunk = self._recv(1.0)
            if chunk:
                text += chunk.decode('latin1')
                last = time.monotonic()
                lines = text.replace('\r\n', '\n').replace('\r', '\n').split('\n')
                if any(line.strip() == '__END_OF__' or line.endswith('__END_OF__') for line in lines):
                    found = True
                    break
        if not found:
            return text + '\n[no end marker within %.0f s]' % timeout
        end = next(i for i, line in enumerate(lines)
                   if line.strip() == '__END_OF__' or line.endswith('__END_OF__'))
        lines[end] = lines[end][:lines[end].find('__END_OF__')]     # marker glued to a file without newline
        echoed = [i for i, line in enumerate(lines[:end]) if MARK in line]
        return '\n'.join(lines[echoed[0] + 1:end] if echoed else lines[:end]).rstrip('\n')

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def interactive(host: str, port: int = 23) -> None:
    """Hand the terminal over to a raw telnet session; Ctrl-] returns."""
    import msvcrt
    import select
    s = socket.create_connection((host, port), timeout=10)
    s.setblocking(False)
    print('\n[connected to %s as root - Ctrl-] returns to the menu]\n' % host)
    try:
        while True:
            r, _, _ = select.select([s], [], [], 0.05)
            if r:
                data = s.recv(4096)
                if not data:
                    print('\n[connection closed by the camera]')
                    return
                out, i = bytearray(), 0
                while i < len(data):
                    b = data[i]
                    if b == 255 and i + 1 < len(data):
                        c = data[i + 1]
                        if c in (251, 252, 253, 254) and i + 2 < len(data):
                            s.sendall(bytes((255, {251: 252, 252: 254, 253: 252, 254: 252}[c], data[i + 2])))
                            i += 3
                            continue
                        if c == 255:
                            out.append(255)
                        i += 2
                        continue
                    out.append(b)
                    i += 1
                if out:
                    sys.stdout.write(bytes(out).decode('latin1'))
                    sys.stdout.flush()
            while msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch == '\x1d':                                  # Ctrl-]
                    print('\n[leaving the shell]')
                    return
                if ch in ('\x00', '\xe0'):                        # arrow / function key prefix
                    if msvcrt.kbhit():
                        msvcrt.getwch()
                    continue
                if ch == '\r':
                    s.sendall(b'\r\n')
                elif ch == '\x08':
                    s.sendall(b'\x7f')
                else:
                    s.sendall(ch.encode('latin1'))
    finally:
        s.close()


def find_camera(ips) -> str:
    """Scan the local /24(s) for a host with port 23 open (the camera's telnetd)."""
    import concurrent.futures
    nets = set()
    for ip in ips:
        if ip.startswith(('169.254.', '127.')):
            continue
        nets.add('.'.join(ip.split('.')[:3]))
    if not nets:
        return ''
    hosts = ['%s.%d' % (n, h) for n in sorted(nets) for h in range(1, 255)]

    def probe(h):
        s = socket.socket()
        s.settimeout(0.35)
        try:
            s.connect((h, 23))
            return h
        except OSError:
            return ''
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        for r in pool.map(probe, hosts):
            if r:
                return r
    return ''


def connect(wait: float):
    """Join the hotspot and connect to the camera; returns a Telnet object or None."""
    deadline = time.monotonic() + wait
    last_join = 0.0
    reported = None
    while time.monotonic() < deadline:
        if time.monotonic() - last_join > 8:
            join()
            last_join = time.monotonic()
        status, ips = adapter()
        if (status, tuple(ips)) != reported:
            reported = (status, tuple(ips))
            print('  [%s] %s: %s  %s' % (time.strftime('%H:%M:%S'), IFACE, status, ' '.join(ips)), flush=True)
        if status == 'Up' and ips:
            for target in TARGETS:
                try:
                    print('  trying %s:23 ...' % target, flush=True)
                    return Telnet(target, PORT)
                except OSError:
                    pass
            found = find_camera(ips)
            if found:
                try:
                    print('  found the camera at %s' % found, flush=True)
                    return Telnet(found, PORT)
                except OSError:
                    pass
        time.sleep(2)
    return None


OVERVIEW = [
    'uname -a', 'cat /proc/uptime', 'cat /proc/cmdline', 'cat /proc/mtd', 'df -h', 'cat /proc/net/dev',
    'ps', 'ls -la /conf',
]


def main() -> int:
    global IFACE, PROFILE, PORT
    args = sys.argv[1:]
    wait, cmds, direct = 240.0, None, ''
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--wait':
            wait = float(args[i + 1]); i += 2
        elif a == '--iface':
            IFACE = args[i + 1]; i += 2
        elif a == '--profile':
            PROFILE = args[i + 1]; i += 2
        elif a == '--target':
            TARGETS[:] = [args[i + 1]]; i += 2
        elif a == '--port':
            PORT = int(args[i + 1]); i += 2
        elif a == '--host':
            direct = args[i + 1]; i += 2
        elif a == '-f':
            cmds = [l.strip() for l in open(args[i + 1], encoding='utf-8-sig')
                    if l.strip() and not l.lstrip().startswith('#')]
            i += 2
        else:
            cmds = args[i:]
            break
    if direct:
        try:
            t = Telnet(direct, PORT)
        except OSError as e:
            print('cannot connect to %s: %s' % (direct, e))
            return 1
    else:
        print('joining hotspot "%s" on "%s" ...' % (PROFILE, IFACE), flush=True)
        t = connect(wait)
        if t is None:
            print('could not reach the camera within %.0f s' % wait)
            return 1
    print('--- connected: root shell on the camera ---', flush=True)
    try:
        t.settle(1.0, 8.0)
        for cmd in (cmds if cmds is not None else OVERVIEW):
            out = t.run(cmd)
            print('/ # %s\n%s' % (cmd, out.rstrip()), flush=True)
    finally:
        t.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
