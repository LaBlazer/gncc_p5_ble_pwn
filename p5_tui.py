#!/usr/bin/env python3
"""GNCC P5 (GP5_A10S14A5 / Anyka AK3918AV130) root-tool TUI.

A small menu-driven interface for the whole procedure: bring the camera's root telnet shell up
(its own hotspot *or* an external Wi-Fi), open a shell, and install persistent boot access.

  python p5_tui.py

Keys: arrows / j k to move, Enter to run, q to quit.  In the shell, Ctrl-] returns to the menu.
"""
import curses
import sys
import time

import p5_flows as fl

TITLE = 'GNCC P5 root tool  -  GP5_A10S14A5 (Anyka AK3918AV130)'

MENU = [
    ('1', 'Check camera (BLE + command channel)', 'check'),
    ('2', 'Root & open shell - camera\'s own hotspot', 'own_ap'),
    ('3', 'Root & open shell - external hotspot / Wi-Fi', 'hotspot'),
    ('4', 'Open shell (already rooted)', 'shell'),
    ('5', 'Install persistent access (flash the app image)', 'persist'),
    ('6', 'Restore original app image', 'restore'),
    ('q', 'Quit', 'quit'),
]


class App:
    def __init__(self, screen):
        self.scr = screen
        self.sel = 0
        self.log_lines = []
        self.status = 'ready'
        self.host = ''
        self.iface = self.default_iface()
        curses.curs_set(0)
        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
        except curses.error:
            pass

    # ---------------------------------------------------------------- rendering
    @staticmethod
    def default_iface() -> str:
        names = [a.split('|')[0] for a in fl.adapters()]
        for preferred in ('Wi-Fi',):
            if preferred in names:
                return preferred
        for n in names:
            if 'wi-fi' in n.lower() or 'wireless' in n.lower():
                return n
        return names[0] if names else 'Wi-Fi'

    def log(self, text: str):
        for line in str(text).splitlines() or ['']:
            self.log_lines.append(line)
        self.log_lines = self.log_lines[-2000:]
        self.draw()

    def draw(self):
        scr = self.scr
        scr.erase()
        h, w = scr.getmaxyx()
        try:
            scr.attron(curses.color_pair(1) | curses.A_BOLD)
            scr.addnstr(0, 0, TITLE.ljust(w - 1), w - 1)
            scr.attroff(curses.color_pair(1) | curses.A_BOLD)
            scr.addstr(1, 0, ('status: %s   interface: %s   camera: %s'
                              % (self.status, self.iface, self.host or '-'))[:w - 1])
            scr.hline(2, 0, curses.ACS_HLINE, w - 1)
            y = 3
            for key, label, _act in MENU:
                attr = curses.A_REVERSE if MENU[self.sel][0] == key else curses.A_NORMAL
                scr.addnstr(y, 2, '[%s] %s' % (key, label), w - 4, attr)
                y += 1
            scr.hline(y, 0, curses.ACS_HLINE, w - 1)
            y += 1
            room = h - y - 2
            for line in self.log_lines[-room:] if room > 0 else []:
                scr.addnstr(y, 1, line, w - 2)
                y += 1
            scr.attron(curses.A_DIM)
            scr.addnstr(h - 1, 0, 'up/down: move   enter: run   ctrl-]: leave shell   q: quit', w - 1)
            scr.attroff(curses.A_DIM)
        except curses.error:
            pass
        scr.refresh()

    def prompt(self, text: str, default: str = '', secret: bool = False) -> str:
        scr, h, w = self.scr, *self.scr.getmaxyx()
        curses.curs_set(1)
        curses.echo(not secret)
        scr.addnstr(h - 1, 0, ' ' * (w - 1), w - 1)
        scr.addnstr(h - 1, 0, text + ' ', w - 1)
        scr.refresh()
        try:
            chars = []
            while True:
                ch = scr.get_wch()
                if ch in ('\n', '\r', curses.KEY_ENTER):
                    break
                if ch == '\x1b':
                    curses.curs_set(0)
                    return ''
                if ch in ('\x08', '\x7f'):
                    if chars:
                        chars.pop()
                        if secret:
                            scr.addnstr(h - 1, len(text) + 2, ' ', len(chars) + 1)
                            scr.move(h - 1, len(text) + 1 + len(chars))
                elif isinstance(ch, str) and ch.isprintable():
                    chars.append(ch)
                    if not secret:
                        pass
                    else:
                        scr.addch(h - 1, len(text) + 1 + len(chars) - 1, '*')
                        scr.refresh()
        finally:
            curses.curs_set(0)
            curses.noecho()
        return ''.join(chars) or default

    def confirm(self, text: str) -> bool:
        return self.prompt(text + ' type yes: ').strip().lower() in ('y', 'yes')

    # ---------------------------------------------------------------- actions
    def act_check(self):
        self.status = 'checking camera over BLE ...'
        self.draw()
        fl._cli(['p5_shell.py', 'list'], self.log, timeout=90)
        self.status = 'ready'

    def choose_iface(self):
        names = [a.split('|')[0] for a in fl.adapters()]
        if not names:
            return
        self.log('Interfaces: ' + ', '.join('%d=%s' % (i + 1, n) for i, n in enumerate(names)))
        n = self.prompt('Connect the camera\'s network on which interface? [%s]: ' % self.iface, '1')
        try:
            self.iface = names[int(n) - 1]
        except (ValueError, IndexError):
            pass

    def bring_up(self, own_ap: bool, ssid: str = 'p5', psk: str = '') -> bool:
        self.status = 'preparing telnetd ...'
        self.draw()
        if not fl.prepare_telnetd(self.log):
            self.log('!! telnetd is not listening (is the camera in pairing mode?)')
            return False
        if not fl.wlan_present(self.log):
            self.log('-- Wi-Fi driver not loaded; running one pairing attempt to load it')
            fl.load_driver(self.log)
            if not fl.wlan_present(self.log):
                self.log('!! the camera did not load its Wi-Fi driver')
                return False
        if own_ap:
            if not fl.start_own_hotspot(self.log, ssid, psk):
                self.log('!! the camera\'s hotspot did not come up')
                return False
            self.status = 'joining the camera\'s hotspot ...'
            self.draw()
            fl.connect_wifi(self.log, self.iface, ssid, psk)
        else:
            if not fl.join_network(self.log, ssid, psk):
                self.log('!! the camera did not accept the network')
            self.status = 'joining %s on %s ...' % (ssid, self.iface)
            self.draw()
            fl.connect_wifi(self.log, self.iface, ssid, psk)
        self.status = 'looking for the camera ...'
        self.draw()
        host = fl.find_camera(self.log, timeout=90)
        if not host:
            return False
        self.host = host
        return True

    def act_own_ap(self):
        ssid = self.prompt('hotspot name [p5]: ', 'p5')
        psk = self.prompt('password (empty = open): ', '')
        self.choose_iface()
        if not self.bring_up(True, ssid, psk):
            self.status = 'failed'
            return
        self.open_shell()

    def act_hotspot(self):
        ssid = self.prompt('Wi-Fi name (SSID): ')
        if not ssid:
            return
        psk = self.prompt('password: ', '')
        self.choose_iface()
        if not self.bring_up(False, ssid, psk):
            self.status = 'failed'
            return
        self.open_shell()

    def act_shell(self):
        if not self.host:
            self.status = 'looking for the camera ...'
            self.draw()
            self.host = fl.find_camera(self.log, timeout=60)
        if not self.host:
            self.status = 'camera not found'
            return
        self.open_shell()

    def open_shell(self):
        self.status = 'shell at %s (Ctrl-] to return)' % self.host
        self.draw()
        curses.def_prog_mode()
        curses.endwin()
        try:
            from p5_telnet import interactive
            interactive(self.host)
        except OSError as e:
            print('telnet failed: %s' % e)
            input('press Enter to return to the menu...')
        finally:
            curses.reset_prog_mode()
            self.scr.refresh()
        self.status = 'ready'

    def act_persist(self):
        self.log('Installing persistent access writes a new app image (mtd4) to the camera.')
        self.log('A backup is taken first and the image is verified before and after flashing.')
        mode = self.prompt('mode: ap = camera\'s own hotspot, sta = join a network [ap]: ', 'ap')
        mode = 'sta' if mode.strip().lower().startswith('s') else 'ap'
        ssid = self.prompt('hotspot/network name [p5]: ', 'p5')
        psk = self.prompt('password (empty = open) [%s]: ' % '', '')
        if not self.confirm('Flash mtd4 on the camera now?'):
            self.log('cancelled')
            return
        if not self.host:
            self.host = fl.find_camera(self.log, timeout=60)
        if not self.host:
            return
        self.status = 'verifying the stock app partition ...'
        self.draw()
        fl._cli(['p5_persist.py', 'verify', self.host], self.log, timeout=300)
        self.status = 'building + installing (this writes flash) ...'
        self.draw()
        fl._cli(['p5_persist.py', 'install', self.host, '--flash', '--mode', mode,
                 '--ssid', ssid, '--psk', psk], self.log, timeout=600)
        if self.confirm('Reboot the camera now to test it?'):
            fl.reboot_camera(self.host, self.log)
        self.status = 'ready'

    def act_restore(self):
        if not self.confirm('Restore the original app image from build/app-backup.img?'):
            return
        if not self.host:
            self.host = fl.find_camera(self.log, timeout=60)
        if not self.host:
            return
        fl._cli(['p5_persist.py', 'restore', self.host], self.log, timeout=600)
        if self.confirm('Reboot now?'):
            fl.reboot_camera(self.host, self.log)

    # ---------------------------------------------------------------- main loop
    def run(self):
        while True:
            self.draw()
            ch = self.scr.getch()
            if ch in (curses.KEY_UP, ord('k')):
                self.sel = (self.sel - 1) % len(MENU)
            elif ch in (curses.KEY_DOWN, ord('j')):
                self.sel = (self.sel + 1) % len(MENU)
            elif ch in (curses.KEY_ENTER, 10, 13):
                self.dispatch(MENU[self.sel][2])
            elif ch == ord('q'):
                return
            elif ord('1') <= ch <= ord('6'):
                idx = next(i for i, m in enumerate(MENU) if m[0] == chr(ch))
                self.sel = idx
                self.dispatch(MENU[idx][2])

    def dispatch(self, action):
        if action == 'quit':
            raise SystemExit
        getattr(self, 'act_' + action)()


def main() -> int:
    try:
        curses.wrapper(lambda scr: App(scr).run())
    except SystemExit:
        pass
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
