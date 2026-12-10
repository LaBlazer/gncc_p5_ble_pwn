# GNCC P5 BLE pwn

Root access for the **GNCC P5** camera (model **GP5_A10S14A5**, Anyka **AK3918AV130**, firmware
**10.1.52**) without opening the device.

A stack overflow in the camera's Bluetooth‑LE provisioning parser lets a BLE message execute shell
commands as **root**. This repository wraps that into a small menu-driven tool that puts a **root
telnet shell** on the camera — through the camera's own hotspot or through a Wi‑Fi network it
joins — and can install persistent access that starts at boot.

<!-- picture: drop it in as docs/gncc_p5.jpg and uncomment:
![GNCC P5](docs/gncc_p5.jpg)
-->

Use it only on cameras you own. This is a security research / repair tool: it does not add
features the vendor intended, and a wrong flash can leave the camera without its app (see
*Recovery*).

## Quick start

```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt      # Linux/macOS: .venv/bin/pip
.venv\Scripts\python p5_tui.py
```

The camera must be in **pairing mode**: a freshly booted camera that has not been provisioned yet.
Once it has successfully joined a network it ignores further pairing messages, so a reboot (or a
factory reset) brings pairing mode back.

```
 ┌──────────────────────────────────────────────────────────────────────────────┐
 │ GNCC P5 root tool  -  GP5_A10S14A5 (Anyka AK3918AV130)                       │
 │ status: ready   interface: Wi-Fi   camera: -                                 │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │  [1] Check camera (BLE + command channel)                                    │
 │  [2] Root & open shell - camera's own hotspot                                │
 │  [3] Root & open shell - external hotspot / Wi-Fi                            │
 │  [4] Open shell (already rooted)                                             │
 │  [5] Install persistent access (flash the app image)                         │
 │  [6] Restore original app image                                              │
 │  [q] Quit                                                                    │
 └──────────────────────────────────────────────────────────────────────────────┘
```

Menu 2 brings up an open hotspot `p5` on the camera (`192.168.1.1` / `169.254.1.1`); join it and
telnet in. Menu 3 makes the camera join a Wi‑Fi network you name (its own pairing flow) and finds
it on that network. Ctrl‑] leaves the interactive shell.

The command line tools work on their own too:

```
python p5_shell.py list                     # is the camera answering over BLE?
python p5_shell.py prime                    # one ordinary pairing message (loads the Wi-Fi driver)
python p5_shell.py join "<ssid>" "<pass>"   # make the camera join a network
python find_cam.py -f camera_cmds.txt       # find the camera and run commands over telnet
python p5_telnet.py --host 192.168.1.1 id   # run one command on a rooted camera
```

The BLE address is auto‑discovered (the camera advertises as `osaio-*`); set `P5_ADDR` or pass
`--addr` to skip the scan.

## How it works

* The worker thread builds `{"s":"<ssid>","p":"<pwd>","t":"<token>"}` and the parser derives each
  length from the distance between markers, then copies the token into a 16‑byte stack local with
  `memcpy(..., strlen(...))` — unbounded, no canary.
* A password of the form `X,"t":"…` moves the token marker into the password; a token of 25 bytes
  then overwrites the low three bytes of the saved return address. The high byte is `0x00`
  already, so a full 24‑bit jump target needs no NUL bytes.
* The target is the camera's token buffer in `.bss`; ARMv5 has no execute‑never, so the token's
  first 20 bytes run as Thumb code:
  `add r0, sp, #0xb0 ; blx system@plt ; return to the worker loop` — i.e. `system(<SSID>)`, and the
  camera is ready for the next command.
* A few more details that took a while to get right: `/dev/pts` must be mounted, `telnetd` only
  works through `busybox telnetd -l /bin/sh`, and the SSID field is limited to 32 characters
  (longer files are written in 15‑character `echo -n` chunks plus one `sed` pass).

`fw/DEVICE_FACTS.md` documents the device, flash layout and the full procedure.

## Persistent access

`p5_persist.py` rebuilds the camera's **app** partition (mtd4, squashfs/xz/64K) with one extra step
in `/app/init/app_init.sh`: it mounts `/dev/pts`, starts `busybox telnetd`, and launches
`/conf/keeper.sh` — a small keeper that lives on the writable config partition and can be edited
without reflashing (`/conf/keeper.conf`: `mode=ap|sta`, `ssid`, `psk`).

* `verify` proves the camera's app partition is byte‑identical to `firmware/app-stock.sqfs`, so
  that file is a byte‑exact backup.
* The rebuilt image is checked locally (unsquashfs, hook present, `sh -n`), flashed with
  `flashcp`, and verified by reading the first N bytes of `/dev/mtd4` back and comparing md5.
* Kernel, uboot and rootfs partitions are never touched.

Status, honestly: the hook + keeper mechanism is implemented and was seen running at boot, but it
is not yet reliable end‑to‑end on this hardware. The camera's app keeps Wi‑Fi credentials only in
RAM, so a station‑mode keeper must connect on its own; the camera's own AP mode only beacons after
its Wi‑Fi stack has been initialised. Treat persistent mode as work in progress and keep the
on‑demand route (menu 2/3) as the reliable path.

## Recovery

`firmware/` contains the stock images for this model:

| file | content |
|---|---|
| `GP5_A10S14A5_10.1.52.bin` | complete 8 MB SPI flash image (uboot, dtb, kernel, rootfs, app, config) |
| `app-stock.sqfs` | the stock app partition (mtd4), byte‑exact — used by `p5_persist.py restore` |

If the app partition is broken, `p5_persist.py restore <camera-ip>` writes it back. If the camera
no longer boots to its app, the serial console is on `ttySAK0` (115200 8N1) on the UART pads, and
the full image can be written with a programmer or from U‑Boot.

## Requirements / notes

* Windows: `windows-curses` is needed for the TUI (see `requirements.txt`); Linux/macOS use the
  standard `curses`.
* Windows Python has no `curses`; everything else is cross‑platform.
* The camera's BusyBox is a cut‑down build (no `nc`, no `base64`, no `head`/`wc`); the tool only
  uses applets that are present.
* Firmware note: this camera is **Anyka AK3918AV130**. Thingino targets Ingenic SoCs, so it does
  not apply here; with root the practical options are de‑clouding/hardening the stock firmware or
  a modified stock image.

## Files

| file | purpose |
|---|---|
| `p5_tui.py` | the menu UI |
| `p5_flows.py` | the steps behind the menu (BLE prep, hotspot, joining, discovery) |
| `p5_shell.py` | BLE command channel + payload builder + batch runner |
| `p5_ble.py` | BLE protocol (frames, CRC‑16, camera client, discovery) |
| `p5_telnet.py` | telnet client (`run` commands, `interactive` shell) |
| `find_cam.py` | locate the camera by scanning for port 23 |
| `p5_persist.py` | builds the patched app image, verifies, flashes, restores |
| `gncc_p5_arm.py` | the model‑specific payload (frame layout, shellcode, addresses) |
| `docs/DEVICE_FACTS.md` | device, flash layout and procedure details |
| `firmware/` | stock images for recovery |

## Credits / license

The BLE provisioning protocol and the firmware layout were reverse‑engineered from the stock
firmware image. GPLv3 (see `LICENSE`).
