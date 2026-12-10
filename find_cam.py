#!/usr/bin/env python3
"""Find the camera by scanning this PC's non-loopback IPv4 /24(s) for an open port 23, then optionally
run commands through telnet.  Usage: python find_cam.py [command ...]"""
import concurrent.futures
import ipaddress
import socket
import subprocess
import sys
import time

import p5_telnet as t



def addresses() -> dict:
    out = subprocess.run(
        ['powershell', '-NoProfile', '-Command',
         "Get-NetIPAddress -AddressFamily IPv4 | Select-Object -ExpandProperty IPAddress"],
        capture_output=True, text=True).stdout.split()
    nets = {}
    for ip in out:
        if ip.startswith(('127.', '169.254.')):
            continue
        nets.setdefault('.'.join(ip.split('.')[:3]), []).append(ip)
    return nets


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


def main() -> int:
    for _ in range(20):
        nets = addresses()
        if nets:
            break
        print('waiting for a usable IPv4 address ...', flush=True)
        time.sleep(3)
    if not nets:
        print('this PC has no usable IPv4 address outside loopback/link-local')
        return 1
    print('subnets to scan:', ', '.join('%s.0/24 (%s)' % (n, ' '.join(v)) for n, v in nets.items()))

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

    hosts = ['%s.%d' % (n, h) for n in nets for h in range(1, 255)]
    t0 = time.time()
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=96) as pool:
        for r in pool.map(probe, hosts):
            if r:
                found.append(r)
    print('port 23 open at: %s (%.1f s)' % (found or 'nothing', time.time() - t0))
    if not found:
        return 1
    tn = t.Telnet(found[0], 23)
    try:
        tn.settle(1.0, 8.0)
        if sys.argv[1:2] == ['-f']:
            cmds = [l.rstrip('\n') for l in open(sys.argv[2], encoding='utf-8-sig')
                    if l.strip() and not l.lstrip().startswith('#')]
        else:
            cmds = sys.argv[1:] or ['uname -a', 'cat /proc/uptime', 'id', 'ps']
        for c in cmds:
            print('\n/ # %s\n%s' % (c, tn.run(c).rstrip()))
    finally:
        tn.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
