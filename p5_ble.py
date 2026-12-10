#!/usr/bin/env python3
"""Minimal Bluetooth-LE layer for the GNCC P5 provisioning protocol.

Frames (written to characteristic ...5001):
    70 <flags> <seq> <len> <subcmd> <crc16 hi> <crc16 lo> <payload>
The CRC is the table-driven CRC-16 used by the camera's ble_smt_received().  Replies (acks and the
Wi-Fi list) arrive as indications on ...5002 / notifications on ...5003.

The camera advertises as "osaio-xxxx-xxx"; the BLE address is the Wi-Fi MAC plus one.  The address can
also be given in the P5_ADDR environment variable or with --addr.
"""
import asyncio
import os

try:
    from bleak import BleakClient, BleakScanner
except ImportError:                       # payload building does not need BLE
    BleakClient = BleakScanner = None

UUID_WRITE = '3e3d1158-5656-4217-b715-266f37eb5001'
UUID_INDICATE = '3e3d1158-5656-4217-b715-266f37eb5002'
UUID_NOTIFY = '3e3d1158-5656-4217-b715-266f37eb5003'

SUB_SSID, SUB_PWD, SUB_TOKEN, SUB_APPLY, SUB_AP_LIST = 0x01, 0x02, 0x05, 0xA0, 0xA1

NAME_PREFIX = 'osaio-'

_CRC_HEX = (
    '0000,1189,2312,329b,4624,57ad,6536,74bf,8c48,9dc1,af5a,bed3,ca6c,dbe5,e97e,f8f7,'
    '1081,0108,3393,221a,56a5,472c,75b7,643e,9cc9,8d40,bfdb,ae52,daed,cb64,f9ff,e876,'
    '2102,308b,0210,1399,6726,76af,4434,55bd,ad4a,bcc3,8e58,9fd1,eb6e,fae7,c87c,d9f5,'
    '3183,200a,1291,0318,77a7,662e,54b5,453c,bdcb,ac42,9ed9,8f50,fbef,ea66,d8fd,c974,'
    '4204,538d,6116,709f,0420,15a9,2732,36bb,ce4c,dfc5,ed5e,fcd7,8868,99e1,ab7a,baf3,'
    '5285,430c,7197,601e,14a1,0528,37b3,263a,decd,cf44,fddf,ec56,98e9,8960,bbfb,aa72,'
    '6306,728f,4014,519d,2522,34ab,0630,17b9,ef4e,fec7,cc5c,ddd5,a96a,b8e3,8a78,9bf1,'
    '7387,620e,5095,411c,35a3,242a,16b1,0738,ffcf,ee46,dcdd,cd54,b9eb,a862,9af9,8b70,'
    '8408,9581,a71a,b693,c22c,d3a5,e13e,f0b7,0840,19c9,2b52,3adb,4e64,5fed,6d76,7cff,'
    '9489,8500,b79b,a612,d2ad,c324,f1bf,e036,18c1,0948,3bd3,2a5a,5ee5,4f6c,7df7,6c7e,'
    'a50a,b483,8618,9791,e32e,f2a7,c03c,d1b5,2942,38cb,0a50,1bd9,6f66,7eef,4c74,5dfd,'
    'b58b,a402,9699,8710,f3af,e226,d0bd,c134,39c3,284a,1ad1,0b58,7fe7,6e6e,5cf5,4d7c,'
    'c60c,d785,e51e,f497,8028,91a1,a33a,b2b3,4a44,5bcd,6956,78df,0c60,1de9,2f72,3efb,'
    'd68d,c704,f59f,e416,90a9,8120,b3bb,a232,5ac5,4b4c,79d7,685e,1ce1,0d68,3ff3,2e7a,'
    'e70e,f687,c41c,d595,a12a,b0a3,8238,93b1,6b46,7acf,4854,59dd,2d62,3ceb,0e70,1ff9,'
    'f78f,e606,d49d,c514,b1ab,a022,92b9,8330,7bc7,6a4e,58d5,495c,3de3,2c6a,1ef1,0f78'
)
CRC_TABLE = [int(x, 16) for x in _CRC_HEX.split(',')]


def crc16(data: bytes) -> int:
    crc = 0
    for b in data:
        crc = CRC_TABLE[(b ^ crc) & 0xFF] ^ (crc >> 8)
    return (~crc) & 0xFFFF


def frame(subcmd: int, payload: bytes, seq: int = 1, ack: bool = False) -> bytes:
    assert 1 <= len(payload) <= 255
    c = crc16(payload)
    return bytes((0x70, 0x04 if ack else 0x00, seq & 0xFF, len(payload), subcmd,
                  c >> 8, c & 0xFF)) + payload


def compose(ssid: bytes, pwd: bytes, token: bytes) -> bytes:
    """The string the camera's worker thread builds before parsing (for tests/simulation)."""
    return b'{"s":"' + ssid + b'","p":"' + pwd + b'","t":"' + token + b'"}'


def ap_entries(msgs):
    """Wi-Fi list frames (subcmd 0xA1) with more than the two ack bytes."""
    return [d for _t, d in msgs if len(d) >= 10 and d[4] == SUB_AP_LIST and d[3] > 2]


def default_addr():
    return os.environ.get('P5_ADDR', '')


async def _discover(timeout: float = 12.0):
    if BleakScanner is None:
        return None
    try:
        devices = await BleakScanner.discover(timeout=timeout)
    except Exception:                      # noqa: BLE001
        return None
    for d in devices:
        name = (d.name or '')
        if name.lower().startswith(NAME_PREFIX):
            return d.address
    return None


def resolve_addr(addr: str = '') -> str:
    """Address from the argument, P5_ADDR, or a BLE scan for "<prefix>*"."""
    if addr:
        return addr
    if default_addr():
        return default_addr()
    found = asyncio.run(_discover()) if BleakScanner is not None else None
    return found or ''


class Camera:
    """One BLE connection to the camera, with notifications collected in `rx`."""

    def __init__(self, addr: str):
        self.addr = addr
        self.drop_time = None
        self.closing = False
        self.client = BleakClient(addr, disconnected_callback=self._dropped)
        self.seq = 0
        self.rx = []

    def _dropped(self, _client):
        import time
        self.drop_time = time.monotonic()
        if not self.closing:
            print('  link dropped by the camera', flush=True)

    async def __aenter__(self):
        await self.client.connect()
        self.chr = {c.uuid.lower(): c for c in self.client.services.characteristics.values()}
        for u in (UUID_INDICATE, UUID_NOTIFY):
            if u in self.chr:
                await self.client.start_notify(self.chr[u], self._on_rx)
        return self

    async def __aexit__(self, *exc):
        self.closing = True
        try:
            await self.client.disconnect()
        except Exception:                  # noqa: BLE001
            pass

    def _on_rx(self, _sender, data: bytearray):
        import time
        self.rx.append((time.monotonic(), bytes(data)))

    async def send(self, subcmd: int, payload: bytes, ack: bool = False):
        self.seq += 1
        await self.client.write_gatt_char(self.chr[UUID_WRITE],
                                          frame(subcmd, payload, self.seq, ack), response=True)
