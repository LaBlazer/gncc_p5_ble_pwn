#!/usr/bin/env python3
"""Reusable flows behind the TUI (and usable from a shell): BLE preparation, the two network modes,
discovery, and the persistent-access installer.  Every long step reports through a `log` callback."""
import concurrent.futures
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
BUILD = os.path.join(HERE, 'build')


def _cli(args, log, timeout=600):
    """Run one of the command-line tools, streaming its output into `log`."""
    log('$ python %s' % ' '.join(args))
    proc = subprocess.Popen([PY, '-u'] + args, cwd=HERE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    out = []
    try:
        for line in proc.stdout:
            line = line.rstrip('\n')
            out.append(line)
            log('  ' + line)
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        log('  (timed out)')
    return proc.returncode, '\n'.join(out)


def run_batch(commands, log):
    """Run a list of camera commands through p5_shell.py's batch mode."""
    os.makedirs(BUILD, exist_ok=True)
    path = os.path.join(BUILD, 'flow.txt')
    with open(path, 'w', newline='\n') as f:
        f.write('\n'.join(commands) + '\n')
    return _cli(['p5_shell.py', 'batch', path], log)


# ------------------------------------------------------------------ BLE preparation
HELPER = [':script /tmp/g', 'grep -q "$2" "$1" && sleep 20', ':end']

PREP = HELPER + [
    'mkdir -p /dev/pts',
    'mount -t devpts devpts /dev/pts',
    'busybox telnetd -l /bin/sh',
    'sleep 2',
    'cat /proc/net/tcp >/tmp/t',
    '? sh /tmp/g /tmp/t :0017',
]


def prepare_telnetd(log) -> bool:
    """Mount /dev/pts and start the root telnet daemon; True if it is listening."""
    log('-- preparing the camera\'s root shell (telnetd on port 23)')
    _rc, out = run_batch(PREP, log)
    return 'TRUE' in out.split('sh /tmp/g /tmp/t :0017')[-1]


def wlan_present(log) -> bool:
    _rc, out = run_batch(HELPER + ['cat /proc/net/dev >/tmp/d', '? sh /tmp/g /tmp/d wlan0'], log)
    return 'TRUE' in out.split('sh /tmp/g /tmp/d wlan0')[-1]


def load_driver(log) -> bool:
    """Run one ordinary pairing attempt: that is what makes the camera load the Wi-Fi driver."""
    log('-- loading the Wi-Fi driver (one ordinary pairing message; the camera may reboot)')
    _cli(['p5_shell.py', 'prime'], log, timeout=200)
    return wlan_present(log)


def ap_commands(ssid='p5', psk=''):
    keys = '    key_mgmt=WPA-PSK\n    psk="%s"\n' % psk if psk else '    key_mgmt=NONE\n'
    return HELPER + [
        ':script /tmp/c',
        'ctrl_interface=/var/run/wpa_supplicant',
        'network={',
        '    ssid="%s"' % ssid,
        '    scan_ssid=1',
        '    mode=2',
        '    frequency=2437',
    ] + keys.rstrip('\n').split('\n') + [
        '}',
        ':end',
        ':script /tmp/k3',
        'cp /app/bin/wpa_sup* /tmp/W',
        'killall wpa_supplicant',
        'sleep 1',
        'killall wpa_supplicant',
        'ifconfig wlan0 up',
        '/tmp/W -q -iwlan0 -c/tmp/c >/tmp/e 2>&1 &',
        'sleep 5',
        'ifconfig wlan0 192.168.1.1',
        'ifconfig wlan0:1 169.254.1.1',
        ':end',
        'sh /tmp/k3 >/tmp/l 2>&1 &',
        'sleep 12',
        'cat /proc/net/tcp >/tmp/t',
        '? sh /tmp/g /tmp/t :0017',
    ]


def start_own_hotspot(log, ssid='p5', psk='') -> bool:
    """Take the radio over with the camera's own access point."""
    log('-- starting the camera\'s own hotspot "%s"' % ssid)
    _rc, out = run_batch(ap_commands(ssid, psk), log)
    ok = 'TRUE' in out.split('sh /tmp/g /tmp/t :0017')[-1]
    if ok:
        log('   hotspot is up; the camera is 192.168.1.1 and 169.254.1.1')
    return ok


def join_network(log, ssid, psk) -> bool:
    log('-- asking the camera to join "%s" (normal pairing flow)' % ssid)
    _rc, out = _cli(['p5_shell.py', 'join', ssid, psk], log, timeout=200)
    return 'net_err' not in out or 'google_dns_err' in out or 'pair_info' in out


# ------------------------------------------------------------------ PC networking
def adapters() -> list:
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          "Get-NetAdapter | Where-Object {$_.Status -ne 'Disabled'} | "
                          "ForEach-Object { $_.Name + '|' + $_.InterfaceDescription }"],
                         capture_output=True, text=True).stdout
    return [l.strip() for l in out.splitlines() if '|' in l]


def iface_ip(iface: str) -> str:
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          "(Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv4 "
                          "-ErrorAction SilentlyContinue).IPAddress" % iface],
                         capture_output=True, text=True).stdout
    ips = out.split()
    return ips[0] if ips else ''


def profile_xml(ssid: str, psk: str) -> str:
    if psk:
        sec = ('<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>'
               '<useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType>'
               '<protected>false</protected><keyMaterial>%s</keyMaterial></sharedKey>' % psk)
    else:
        sec = ('<authEncryption><authentication>open</authentication><encryption>none</encryption>'
               '<useOneX>false</useOneX></authEncryption>')
    return ('<?xml version="1.0"?>\n<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
            '\n<name>%s</name>\n<SSIDConfig><SSID><name>%s</name></SSID></SSIDConfig>'
            '\n<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>'
            '\n<MSM><security>%s</security></MSM>\n</WLANProfile>\n' % (ssid, ssid, sec))


def connect_wifi(log, iface: str, ssid: str, psk: str, wait: float = 45) -> bool:
    """Join a Wi-Fi network from this PC (a saved profile is created first)."""
    os.makedirs(BUILD, exist_ok=True)
    path = os.path.join(BUILD, 'wifi.xml')
    with open(path, 'w', encoding='utf-8') as f:
        f.write(profile_xml(ssid, psk))
    log('-- joining "%s" on %s' % (ssid, iface))
    subprocess.run('netsh wlan add profile filename="%s" interface="%s" user=all' % (path, iface),
                   shell=True, capture_output=True, text=True)
    subprocess.run('netsh wlan connect name="%s" interface="%s"' % (ssid, iface),
                   shell=True, capture_output=True, text=True)
    end = time.monotonic() + wait
    while time.monotonic() < end:
        ip = iface_ip(iface)
        if ip and not ip.startswith('169.254.'):
            log('   %s has %s' % (iface, ip))
            return True
        if ip:
            log('   %s has %s (no DHCP, link-local)' % (iface, ip))
            return True
        time.sleep(2)
    log('   no address on %s' % iface)
    return False


# ------------------------------------------------------------------ discovery
def find_camera(log=None, timeout=120) -> str:
    import find_cam
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        nets = find_cam.addresses()
        if not nets:
            if log:
                log('-- waiting for a network address outside the home LAN ...')
            time.sleep(3)
            continue
        hosts = ['%s.%d' % (n, h) for n in nets for h in range(1, 255)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
            for r in pool.map(find_cam.probe, hosts):
                if r:
                    if log:
                        log('-- camera found at %s (port 23 open)' % r)
                    return r
        time.sleep(3)
    if log:
        log('-- camera not found on %s' % ', '.join('%s.0/24' % n for n in find_cam.addresses()))
    return ''


def reboot_camera(host: str, log) -> None:
    from p5_telnet import Telnet
    try:
        tn = Telnet(host, 23)
        tn.settle(0.5, 5)
        tn.run('reboot', timeout=5)
        tn.close()
        log('-- reboot requested')
    except OSError as e:
        log('-- reboot: %s' % e)
