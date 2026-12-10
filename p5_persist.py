#!/usr/bin/env python3
"""Make root telnet survive reboots on the GNCC P5 (GP5_A10S14A5 / Anyka AK3918AV130).

How it works
  The stock app partition (mtd4, squashfs/xz/64K) is rebuilt with one extra step in
  /app/init/app_init.sh: it mounts /dev/pts and, if present, starts /conf/keeper.sh in the
  background (before the camera's main program).  The keeper itself lives on the writable config
  partition (jffs2), so it can be edited later without reflashing.

  /conf/keeper.conf selects how the camera is reached:
    mode=ap    the camera runs its own access point (default name "p5", open unless psk is set)
    mode=sta   the camera joins a Wi-Fi network through its own pairing data
  In both modes the keeper starts `busybox telnetd -l /bin/sh` (root, no password) and keeps it up.

Safety
  * `verify` proves the camera's app partition is byte-identical to the stock image shipped in
    `firmware/app-stock.sqfs`, so that image is a byte-exact backup for `restore`.
  * the rebuilt image is checked locally (unsquashfs, hook present, `sh -n`), must fit the
    partition, and the flash is verified by reading the first N bytes back and comparing md5.
  * the kernel, uboot and rootfs partitions are never touched; the serial console on ttySAK0
    (115200 8N1) remains as the recovery path.  The complete stock flash is in
    `firmware/GP5_A10S14A5_10.1.52.bin`.

usage
  python p5_persist.py build  [--mode ap|sta] [--ssid NAME] [--psk PASS]
  python p5_persist.py verify <camera-ip>
  python p5_persist.py install <camera-ip> [--flash] [--mode ap|sta] [--ssid NAME] [--psk PASS]
  python p5_persist.py restore <camera-ip>
"""
import argparse
import hashlib
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, 'build')
FW_SQFS = os.path.join(HERE, 'firmware', 'app-stock.sqfs')
FW_IMAGE = os.path.join(HERE, 'firmware', 'GP5_A10S14A5_10.1.52.bin')
PART_SIZE = 0x4A0000


def wsl_path(p: str) -> str:
    """C:/path/to/repo -> /mnt/c/path/to/repo (for calling mksquashfs/unsquashfs through WSL)."""
    p = os.path.abspath(p)
    drive, rest = os.path.splitdrive(p)
    rest = rest.replace('\\', '/')
    return '/mnt/%s%s' % (drive.rstrip(':').lower(), rest)


LINUX = wsl_path(HERE)


def wsl(script: str):
    path = os.path.join(BUILD, 'wsl.sh')
    os.makedirs(BUILD, exist_ok=True)
    with open(path, 'w', newline='\n') as f:
        f.write('#!/bin/bash\nset -e\n' + script)
    return subprocess.run(['wsl', '-d', 'Ubuntu', '--', 'bash', LINUX + '/build/wsl.sh'],
                          capture_output=True, text=True)


def sqfs_size(path: str) -> int:
    """Bytes actually used by a squashfs image (superblock field `bytes_used`)."""
    with open(path, 'rb') as f:
        f.seek(40)
        return int.from_bytes(f.read(8), 'little')


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def sh(host: str, command: str, timeout: float = 120.0) -> str:
    """Run one command on the camera's root telnet shell."""
    sys.path.insert(0, HERE)
    from p5_telnet import Telnet
    tn = Telnet(host, 23)
    try:
        tn.settle(0.6, 6.0)
        return tn.run(command, timeout)
    finally:
        tn.close()


def pc_ip_for(host: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((host, 23))
        return s.getsockname()[0]
    finally:
        s.close()


# ------------------------------------------------------------------ the boot keeper (written to /conf)
KEEPER = r'''#!/bin/sh
# /conf/keeper.sh - root telnet (and optionally the camera's own hotspot) at every boot.
# Configuration: /conf/keeper.conf   mode=ap|sta  ssid=...  psk=...
CONF=/conf/keeper.conf
AP_CONF=/tmp/keeper-wpa.conf
STA_CONF=/tmp/keeper-sta.conf
LOG=/tmp/keeper.log
mode=ap
ssid=p5
psk=
[ -f "$CONF" ] && . "$CONF"

log() { echo "$(date '+%m-%d %H:%M:%S') $*" >>"$LOG"; }
log "keeper start (mode=$mode ssid=$ssid)"

mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null
mkdir -p /sys
mount -t sysfs sysfs /sys 2>/dev/null

cp /app/bin/wpa_sup* /tmp/W 2>/dev/null
chmod +x /tmp/W 2>/dev/null

# minimal DHCP client script (busybox udhcpc needs one; the app's is not there at boot)
cat >/tmp/keeper-udhcpc.sh <<'EOS'
#!/bin/sh
case "$1" in
  bound|renew)
    ifconfig "$interface" "$ip" netmask "$subnet" broadcast "$broadcast" up
    [ -n "$router" ] && route del default 2>/dev/null; [ -n "$router" ] && route add default gw "$router"
    ;;
esac
EOS
chmod +x /tmp/keeper-udhcpc.sh

write_conf() {
  {
    echo "ctrl_interface=/var/run/wpa_supplicant"
    echo "network={"
    echo "    ssid=\"$ssid\""
    echo "    scan_ssid=1"
    if [ "$1" = "ap" ]; then
      echo "    mode=2"
      echo "    frequency=2437"
      if [ -n "$psk" ]; then
        echo "    key_mgmt=WPA-PSK"
        echo "    psk=\"$psk\""
      else
        echo "    key_mgmt=NONE"
      fi
    else
      if [ -n "$psk" ]; then
        echo "    key_mgmt=WPA-PSK"
        echo "    psk=\"$psk\""
      else
        echo "    key_mgmt=NONE"
      fi
    fi
    echo "}"
  } >"$2"
}

has_ip() { ifconfig wlan0 2>/dev/null | grep -q 'inet addr'; }

start_ap() {
  write_conf ap "$AP_CONF"
  killall wpa_supplicant 2>/dev/null
  sleep 1
  ifconfig wlan0 up
  /tmp/W -q -iwlan0 -c"$AP_CONF" -P/tmp/W.pid >/tmp/keeper-wpa.log 2>&1 &
  sleep 5
  ifconfig wlan0 192.168.1.1
  ifconfig wlan0:1 169.254.1.1
  log "AP started (ssid=$ssid)"
}

start_sta() {
  write_conf sta "$STA_CONF"
  killall wpa_supplicant 2>/dev/null
  sleep 1
  ifconfig wlan0 up
  /tmp/W -q -iwlan0 -c"$STA_CONF" -P/tmp/W.pid >/tmp/keeper-wpa.log 2>&1 &
  sleep 8
  log "joining $ssid"
  udhcpc -i wlan0 -b -p /tmp/udhcpc.pid -s /tmp/keeper-udhcpc.sh >>"$LOG" 2>&1
}

n=0
while true; do
  if ! grep -q wlan0 /proc/net/dev; then
    n=$((n+1))
    if [ $n -le 3 ]; then
      /sbin/insmod /app/drivers/atbm6132c_wifi_usb.ko 2>>"$LOG" &
    fi
    sleep 10
    continue
  fi
  n=0
  if [ "$mode" = "ap" ]; then
    if ! kill -0 $(cat /tmp/W.pid 2>/dev/null) 2>/dev/null; then
      start_ap
    else
      ifconfig wlan0 192.168.1.1 2>/dev/null
      ifconfig wlan0:1 169.254.1.1 2>/dev/null
    fi
  else
    if [ -n "$ssid" ] && ! has_ip; then
      start_sta
    fi
  fi
  if ! ps | grep -q '[t]elnetd'; then
    busybox telnetd -l /bin/sh
    log "telnetd started"
  fi
  sleep 10
done
'''


def build(mode: str = 'ap', ssid: str = 'p5', psk: str = '') -> str:
    """Create build/app-persist.sqfs from the stock /app tree plus the boot hook."""
    os.makedirs(BUILD, exist_ok=True)
    with open(os.path.join(BUILD, 'keeper.sh'), 'w', newline='\n') as f:
        f.write(KEEPER)
    script = f'''
rm -rf "{LINUX}/build/app"
unsquashfs -q -d "{LINUX}/build/app" "{LINUX}/firmware/app-stock.sqfs" >/dev/null
if ! grep -q keeper.sh "{LINUX}/build/app/init/app_init.sh"; then
  cat > /tmp/hook.txt <<'X'
# --- persistent access (added by p5_persist.py) ---
if [ -x /conf/keeper.sh ]; then
    /conf/keeper.sh >/tmp/keeper.log 2>&1 &
fi
X
  awk 'FNR==NR {{h = h $0 "\\n"; next}} /^\\/tmp\\/daemon @ipc/ && !done {{printf "%s", h; done=1}} {{print}}' \
      /tmp/hook.txt "{LINUX}/build/app/init/app_init.sh" > /tmp/ai
  mv /tmp/ai "{LINUX}/build/app/init/app_init.sh"
fi
cp "{LINUX}/build/keeper.sh" "{LINUX}/build/app/init/keeper.sh"
rm -f "{LINUX}/build/app-persist.sqfs"
mksquashfs "{LINUX}/build/app" "{LINUX}/build/app-persist.sqfs" -comp xz -b 65536 -noappend -all-root >/dev/null
'''
    r = wsl(script)
    if r.returncode != 0:
        raise SystemExit('build failed:\n' + r.stdout + r.stderr)
    image = os.path.join(BUILD, 'app-persist.sqfs')
    size = os.path.getsize(image)
    if size > PART_SIZE:
        raise SystemExit('image is %d bytes, larger than the %d-byte partition' % (size, PART_SIZE))
    v = wsl('rm -rf "%s/build/verify"; unsquashfs -q -d "%s/build/verify" "%s/build/app-persist.sqfs" >/dev/null; '
            'grep -c keeper.sh "%s/build/verify/init/app_init.sh"; sh -n "%s/build/verify/init/app_init.sh" && echo SYNTAX_OK'
            % (LINUX, LINUX, LINUX, LINUX, LINUX))
    out = v.stdout.strip()
    print(out)
    if v.returncode != 0 or 'SYNTAX_OK' not in out or out.splitlines()[0].strip() == '0':
        raise SystemExit('image verification failed:\n' + v.stdout + v.stderr)
    print('built %s (%d bytes, limit %d)' % (image, size, PART_SIZE))
    return image


def keeper_conf(mode: str, ssid: str, psk: str) -> str:
    return 'mode=%s\nssid=%s\npsk=%s\n' % (mode, ssid, psk)


def verify_stock(host: str, image: str = FW_SQFS) -> bool:
    """The camera's app partition must equal the stock image we hold (that image is the backup)."""
    size = sqfs_size(image)
    with open(image, 'rb') as f:
        local = hashlib.md5(f.read(size)).hexdigest()
    out = sh(host, 'dd if=/dev/mtdblock4 bs=%d count=1 2>/dev/null | md5sum' % size, timeout=120)
    print('device mtd4 first %d bytes: %s' % (size, out.strip()))
    print('stock image                : %s' % local)
    ok = local in out
    print('=> app partition %s the stock image' % ('MATCHES' if ok else 'DIFFERS from'))
    return ok


def upload(host: str, local: str, remote: str = '/tmp/app.sqfs') -> None:
    """Serve the file with a small HTTP server here and fetch it with the camera's wget."""
    directory, name = os.path.split(local)
    srv = subprocess.Popen([sys.executable, '-m', 'http.server', '8123', '--directory', directory],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        ip = pc_ip_for(host)
        out = sh(host, 'wget -q -O %s http://%s:8123/%s; echo wget=$?; md5sum %s'
                 % (remote, ip, name, remote), timeout=300)
        print(out.strip())
        if 'wget=0' not in out:
            raise SystemExit('upload failed')
        local_md5 = hashlib.md5(open(local, 'rb').read()).hexdigest()
        if local_md5 not in out:
            raise SystemExit('transfer verification failed: local md5 %s\n%s' % (local_md5, out))
        print('upload verified (md5 %s)' % local_md5)
    finally:
        srv.terminate()


def write_camera_file(host: str, path: str, text: str, mode: str = '0644') -> None:
    """Write a whole file on the camera through its telnet shell (here-document)."""
    sys.path.insert(0, HERE)
    from p5_telnet import Telnet
    tn = Telnet(host, 23)
    try:
        tn.settle(0.6, 6.0)
        tn.run_raw(text, 'cat > %s' % path)
        print(tn.run('chmod %s %s; md5sum %s' % (mode, path, path)).strip())
    finally:
        tn.close()


def install(host: str, flash: bool = False, mode: str = 'ap', ssid: str = 'p5', psk: str = '') -> None:
    if not verify_stock(host):
        raise SystemExit('app partition differs from the stock image - not flashing')
    image = build(mode, ssid, psk)
    print('writing /conf/keeper.sh and /conf/keeper.conf ...')
    write_camera_file(host, '/conf/keeper.sh', KEEPER, mode='0755')
    write_camera_file(host, '/conf/keeper.conf', keeper_conf(mode, ssid, psk))
    upload(host, image)
    if not flash:
        print('uploaded only; re-run with --flash to write mtd4')
        return
    size = os.path.getsize(image)
    local_md5 = hashlib.md5(open(image, 'rb').read()).hexdigest()
    out = sh(host, 'flashcp /tmp/app.sqfs /dev/mtd4; echo flashcp=$?', timeout=600)
    print(out.strip())
    if 'flashcp=0' not in out:
        raise SystemExit('flashcp failed')
    check = sh(host, 'dd if=/dev/mtdblock4 bs=%d count=1 2>/dev/null | md5sum' % size, timeout=180)
    print('read back:', check.strip())
    if local_md5 not in check:
        raise SystemExit('read-back md5 does not match the image')
    print('flash verified.  Reboot the camera; the keeper should bring the shell up by itself.')


def restore(host: str) -> None:
    upload(host, FW_SQFS)
    print(sh(host, 'flashcp /tmp/app.sqfs /dev/mtd4; echo flashcp=$?', timeout=600).strip())
    print('stock app image restored')


def camera_ip() -> str:
    import importlib
    import concurrent.futures
    fc = importlib.import_module('find_cam')
    nets = fc.addresses()
    hosts = ['%s.%d' % (n, h) for n in nets for h in range(1, 255)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
        for r in pool.map(fc.probe, hosts):
            if r:
                return r
    return ''


def main() -> int:
    ap = argparse.ArgumentParser(description='persistent root telnet for the GNCC P5')
    ap.add_argument('action', choices=['build', 'verify', 'install', 'restore', 'conf'])
    ap.add_argument('host', nargs='?', default='')
    ap.add_argument('--mode', default='ap', choices=['ap', 'sta'])
    ap.add_argument('--ssid', default='p5')
    ap.add_argument('--psk', default='')
    ap.add_argument('--flash', action='store_true')
    a = ap.parse_args()
    if a.action == 'build':
        build(a.mode, a.ssid, a.psk)
        return 0
    if a.action == 'conf':
        print(keeper_conf(a.mode, a.ssid, a.psk))
        return 0
    host = a.host or camera_ip()
    if not host:
        raise SystemExit('camera not found (is it on this network?)')
    if a.action == 'verify':
        verify_stock(host)
    elif a.action == 'install':
        install(host, a.flash, a.mode, a.ssid, a.psk)
    elif a.action == 'restore':
        restore(host)
    return 0


if __name__ == '__main__':
    sys.exit(main())
