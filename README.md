# GNCC P5 BLE pwn

![GNCC P5 root tool](docs/tui.png)

Root access for the **GNCC P5** camera (model **GP5_A10S14A5**, Anyka **AK3918AV130**, firmware
**10.1.52**) without opening the device.

A stack overflow in the camera's Bluetooth‑LE provisioning parser lets a BLE message execute shell
commands as **root**. This tool wraps that into a small menu UI that gives a **root telnet shell**
— through the camera's own hotspot or through a Wi‑Fi network it joins — and can install
persistent access that starts at boot.

Use it only on cameras you own.

> **Other revisions:** the GNCC P5 also exists in an **Ingenic T23N** version. It uses the same BLE
> provisioning service, frames and CRC, so the protocol layer here applies; its
> platform‑specific exploit (MIPS payload and addresses) is in `platforms/ingenic_t23n/`,
> standalone and **not wired into the tool**. See its README if you want to finish that port.

## Quick start

```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt      # Linux/macOS: .venv/bin/pip
.venv\Scripts\python p5_tui.py
```

The camera must be in **pairing mode** — a freshly booted camera that has not been provisioned
yet. Once it has joined a network it ignores further pairing messages; a reboot (or a factory
reset) brings pairing mode back.

## Using it

| menu | what it does |
|---|---|
| 1 | check that the camera answers over BLE |
| 2 | root it, bring up its own open hotspot `p5` (`192.168.1.1` / `169.254.1.1`) and open a shell |
| 3 | root it, make it join a Wi‑Fi network you name, and open a shell there |
| 4 | open a shell on an already rooted camera |
| 5 | install persistent boot access (flashes the camera's app partition) |
| 6 | restore the original app partition |

In the interactive shell, **Ctrl‑]** returns to the menu.

The command line tools work on their own too:

```
python p5_shell.py list                     # is the camera answering over BLE?
python p5_shell.py prime                    # one ordinary pairing message (loads the Wi-Fi driver)
python p5_shell.py join "<ssid>" "<pass>"   # make the camera join a network
python find_cam.py -f camera_cmds.txt       # find the camera and run commands over telnet
python p5_telnet.py --host 192.168.1.1 id   # run one command on a rooted camera
```

The BLE address is discovered automatically (the camera advertises as `osaio-*`); set `P5_ADDR` or
pass `--addr` to skip the scan.

## How it works

* The worker thread builds `{"s":"<ssid>","p":"<pwd>","t":"<token>"}`, and the parser derives each
  field length from the distance between markers and then copies the token into a 16‑byte stack
  local with `memcpy(..., strlen(...))` — unbounded, no canary.
* A password of the form `X,"t":"…` moves the token marker into the password; a 25‑byte token then
  overwrites the low three bytes of the saved return address (the high byte is already `0x00`, so
  no NUL bytes are needed).
* The return target is the token buffer in `.bss`; ARMv5 has no execute‑never, so the token's first
  20 bytes run as Thumb code: `add r0, sp, #0xb0 ; blx system@plt ; return to the worker loop`, i.e.
  `system(<SSID>)`, and the camera stays ready for the next command.

`docs/DEVICE_FACTS.md` has the device details, flash layout and the full procedure.

## Persistent access (experimental)

`p5_persist.py` rebuilds the camera's **app** partition (mtd4) with one extra step in
`/app/init/app_init.sh`: mount `/dev/pts`, start `busybox telnetd`, and launch `/conf/keeper.sh` —
a keeper on the writable config partition (`/conf/keeper.conf`: `mode=ap|sta`, `ssid`, `psk`) that
can be edited without reflashing.

* `verify` proves the camera's app partition is byte‑identical to `firmware/app-stock.sqfs`, so
  that file is a byte‑exact backup.
* The image is checked locally, flashed with `flashcp`, and the write is verified by reading the
  first N bytes back and comparing md5.
* Kernel, uboot and rootfs partitions are never touched.

Status: on‑demand rooting (menus 2–4) is the reliable path. The boot hook is implemented and was
seen running at boot, but persistent access is not yet dependable end‑to‑end on this hardware.

## Recovery

| file | content |
|---|---|
| `firmware/GP5_A10S14A5_10.1.52.bin` | complete 8 MB SPI flash image (uboot, dtb, kernel, rootfs, app, config) |
| `firmware/app-stock.sqfs` | the stock app partition (mtd4), byte‑exact — used by `p5_persist.py restore` |

`python p5_persist.py restore <camera-ip>` writes the stock app partition back. If the camera no
longer boots to its app, the serial console is on `ttySAK0` (115200 8N1) on the UART pads.

## Requirements

* Windows needs `windows-curses` for the TUI (see `requirements.txt`); Linux/macOS use the standard
  `curses`.
* The camera's BusyBox is a cut‑down build (no `nc`, `base64`, `head`, `wc`); the tool only uses
  applets that are present.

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
| `platforms/ingenic_t23n/` | unfinished Ingenic T23N port (standalone, not wired in) |
| `docs/DEVICE_FACTS.md` | device, flash layout and procedure details |
| `firmware/` | stock images for recovery |

## License

GPLv3 — see `LICENSE`.
