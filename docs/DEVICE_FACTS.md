# GNCC P5 (GP5_A10S14A5) — device facts and procedure

## Device
- SoC: **Anyka AK3918AV130**, ARM926EJ-S rev 5 (ARMv5TE, v5l), 64 MB RAM
- Kernel: Linux 4.4.302-cip94 (Buildroot 2018.02.7_V1.0.05, gcc 5.5.0)
- Firmware userspace: Gwell `gv_ipc` v10.1.52 (`gv_ipc Apr 17 2026`), model strings GP5_A10S14A5
- Wi-Fi: ATBM6132C USB (`/app/drivers/atbm6132c_wifi_usb.ko`), BLE via the same chip; the driver
  creates `wlan0` and `p2p0` and is initialised on demand by the camera's own application
- BusyBox 1.34.1 — a cut‑down build (no `nc`, `base64`, `head`, `wc`, `test`; has `wget`,
  `telnetd`, `md5sum`, `dd`, `sed`, `expr`, `timeout`, `devmem`, `i2cget`, `vi`)

## Flash layout (`/proc/mtd`, SPI NOR, 8 MB)
    mtd0 00040000 uboot      mtd1 00010000 dtb        mtd2 001c0000 kernel
    mtd3 000f0000 rootfs (squashfs, / )                 mtd4 004a0000 app (squashfs, /app)
    mtd5 00060000 config (jffs2, /conf, writable)       mtd6 00800000 all

Root filesystem and /app are read‑only squashfs; /tmp and /var are tmpfs; /conf is a writable
jffs2 volume (device parameters, certificates, the last BLE pairing event).

## Getting a root shell
1. The camera must be in **pairing mode** (fresh boot, not yet provisioned). After a successful
   provisioning it ignores pair data ("in binding"); a reboot or factory reset brings it back.
2. The Wi-Fi driver only exists while the camera's application has initialised it. Sending one
   ordinary pairing message (any SSID) makes it load the driver and brings up `wlan0`.
3. `mkdir -p /dev/pts; mount -t devpts devpts /dev/pts`
4. `busybox telnetd -l /bin/sh` — the explicit applet form; invoking the busybox symlink as
   `telnetd` does not work on this build.
5. Get the camera onto a network the PC is on: either its own hotspot (AP mode; see caveats) or by
   letting the camera join a Wi-Fi network through its normal pairing flow. Then telnet to it
   (root, no password).

## BLE command channel (the exploit)
- Frame `70 <flags> <seq> <len> <subcmd> <crc16 hi> <crc16 lo> <payload>`; subcmds
  0x01 ssid (≤32), 0x02 password, 0x05 token (≤27), 0xA0 apply, 0xA1 Wi-Fi list.
- Parser `_ic_provisioning_parse_pair_info` (0x8fd60 in this build) derives field lengths from the
  first occurrences of `"s":"`, `,"p":"`, `,"t":"`, `"}` and copies the token into a 16‑byte local
  with `memcpy(len = strlen(...))`.
- ARM frame for the parser: `push {r4-r11,lr}` + `sub sp,#0x2c` → the saved return address sits
  52 bytes into the local buffer.
- Payload: password `X,"t":"…` (token marker inside the password) makes the token copy 55 bytes;
  bytes 52‑54 of the copy are the low three bytes of the new return address, byte 55 stays 0x00.
  Jump to the token buffer (0x32E078, `.bss`, executable on ARMv5) where 20 bytes of Thumb code
  run `system(<SSID>)` and then return to the worker loop.
- The copy length depends on the byte right behind the token copy in the handler's frame being
  NUL; an ordinary pairing message with an SSID ≤ 7 characters makes the firmware zero that area.

## Persistence (work in progress)
- The boot hook: `/app/init/app_init.sh` starts `/conf/keeper.sh` in the background. It is built by
  `p5_persist.py`, flashed into mtd4 (squashfs/xz/64K) and verified by read‑back.
- The keeper lives on /conf (`mode=ap|sta`, `ssid`, `psk`), mounts /dev/pts, starts telnetd and
  keeps it alive; in station mode it runs its own wpa_supplicant + udhcpc.
- Caveats found on this hardware: the app stores Wi-Fi credentials only in /tmp (so a reboot
  loses them and the keeper must connect itself), and AP mode only beacons after the camera's own
  Wi-Fi stack has initialised the radio, so a cold‑boot AP is not reliable.

## Recovery
- Serial console: `getty` on `ttySAK0`, 115200 8N1 (UART pads).
- Stock images: `firmware/GP5_A10S14A5_10.1.52.bin` (whole 8 MB flash) and
  `firmware/app-stock.sqfs` (byte‑exact app partition, mtd4) — `p5_persist.py restore` writes the
  latter back.
- The camera's supervisor (`/app/bin/daemon`) reboots the device when the main app (`@ipc`) is
  killed by a signal; a normal exit is ignored.
