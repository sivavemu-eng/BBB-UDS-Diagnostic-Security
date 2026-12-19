#!/usr/bin/env python3
"""
isotp_can.py -- a compact, dependency-free ISO 15765-2 (ISO-TP) layer over SocketCAN,
for the SaTC 2027 UDS-on-CAN experiments (BeagleBone Black can1 <-> Ubuntu can0).

Why pure Python over *raw* CAN (not the kernel can-isotp module):
  the BBB bench runs an old Debian Jessie kernel without the in-tree can-isotp module,
  so we implement ISO-TP in userspace over AF_CAN raw sockets (stdlib `socket`,
  available since Python 3.3). Runs unchanged on the Ubuntu side.

Supports classic 11-bit addressing, normal (no extended address), single-frame and
multi-frame (FF/CF with flow control). Enough for UDS 0x27 (tiny) and 0x29 (a few
hundred bytes of certificate -> multi-frame). Max PDU 4095 bytes (classic ISO-TP).

Transports:
  RawCanTransport(iface)  -- real SocketCAN, for the bench.
  LoopbackPair()          -- two in-memory endpoints wired to each other, for testing
                             the ISO-TP state machine without any CAN hardware.
"""
import collections
import socket
import struct
import threading
import time

CAN_FRAME_FMT = "=IB3x8s"   # can_id (u32), can_dlc (u8), 3 pad, 8 data
CAN_FRAME_SIZE = struct.calcsize(CAN_FRAME_FMT)

# ISO-TP PCI types (high nibble of byte 0)
PCI_SF = 0x0  # single frame
PCI_FF = 0x1  # first frame
PCI_CF = 0x2  # consecutive frame
PCI_FC = 0x3  # flow control
FC_CTS, FC_WAIT, FC_OVFLW = 0x0, 0x1, 0x2

PAD = 0xCC  # CAN frame padding byte (classic CAN pads to 8)


# --- transports ---------------------------------------------------------------
class RawCanTransport:
    """Raw SocketCAN transport for the real bench (iface e.g. 'can0' / 'can1')."""

    def __init__(self, iface, timeout=5.0):
        self.sock = socket.socket(socket.PF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.sock.bind((iface,))
        self.sock.settimeout(timeout)

    def send(self, can_id, data):
        data = bytes(data)[:8]
        frame = struct.pack(CAN_FRAME_FMT, can_id & 0x7FF, len(data), data.ljust(8, bytes([PAD])))
        self.sock.send(frame)

    def recv(self):
        frame = self.sock.recv(CAN_FRAME_SIZE)
        can_id, dlc, payload = struct.unpack(CAN_FRAME_FMT, frame)
        return can_id & 0x7FF, payload[:dlc]

    def close(self):
        self.sock.close()


class LoopbackPair:
    """Two in-memory endpoints: whatever endpoint A sends, endpoint B receives.
    Lets us exercise the full ISO-TP SF/FF/CF/FC logic with no CAN hardware."""

    def __init__(self):
        self.q_ab = collections.deque()
        self.q_ba = collections.deque()
        self.cv = threading.Condition()
        self.a = self._End(self, self.q_ba, self.q_ab)  # A reads q_ba, writes q_ab
        self.b = self._End(self, self.q_ab, self.q_ba)  # B reads q_ab, writes q_ba

    class _End:
        def __init__(self, parent, rq, wq):
            self.parent, self.rq, self.wq = parent, rq, wq

        def send(self, can_id, data):
            with self.parent.cv:
                self.wq.append((can_id & 0x7FF, bytes(data)[:8]))
                self.parent.cv.notify_all()

        def recv(self, timeout=5.0):
            end = time.time() + timeout
            with self.parent.cv:
                while not self.rq:
                    remaining = end - time.time()
                    if remaining <= 0:
                        raise TimeoutError("loopback recv timeout")
                    self.parent.cv.wait(remaining)
                return self.rq.popleft()

        def close(self):
            pass


# --- ISO-TP socket ------------------------------------------------------------
class IsoTpSocket:
    """One ISO-TP endpoint. tx_id: CAN id we transmit on; rx_id: id we listen for.
    block_size / st_min are the flow-control values we advertise as a receiver."""

    def __init__(self, transport, tx_id, rx_id, block_size=0, st_min=0, timeout=5.0):
        self.t = transport
        self.tx_id = tx_id
        self.rx_id = rx_id
        self.block_size = block_size
        self.st_min = st_min
        self.timeout = timeout

    def _recv_frame(self):
        """Read the next CAN frame addressed to us (rx_id), dropping others."""
        end = time.time() + self.timeout
        while True:
            try:
                cid, data = (self.t.recv(timeout=max(0.01, end - time.time()))
                             if isinstance(self.t, LoopbackPair._End) else self.t.recv())
            except (TimeoutError, socket.timeout):
                # Python 3.4 (BBB): socket.timeout is not a subclass of TimeoutError.
                # Normalize so callers (e.g. the ECU idle loop) can catch one type.
                raise TimeoutError("isotp recv timeout")
            if cid == self.rx_id:
                return data
            if time.time() > end:
                raise TimeoutError("isotp recv timeout")

    def send(self, payload: bytes):
        payload = bytes(payload)
        n = len(payload)
        if n > 4095:
            raise ValueError("payload too large for classic ISO-TP")
        if n <= 7:
            self.t.send(self.tx_id, bytes([(PCI_SF << 4) | n]) + payload)
            return
        # First Frame: 12-bit length
        first = bytes([(PCI_FF << 4) | ((n >> 8) & 0x0F), n & 0xFF]) + payload[:6]
        self.t.send(self.tx_id, first)
        sent = 6
        # wait for Flow Control
        sn = 1
        while sent < n:
            fc = self._recv_frame()
            if (fc[0] >> 4) != PCI_FC:
                raise RuntimeError("expected FC, got 0x%02X" % fc[0])
            fs = fc[0] & 0x0F
            if fs == FC_OVFLW:
                raise RuntimeError("receiver overflow")
            if fs == FC_WAIT:
                continue
            bs = fc[1] if len(fc) > 1 else 0
            stmin = fc[2] if len(fc) > 2 else 0
            count = 0
            while sent < n and (bs == 0 or count < bs):
                chunk = payload[sent:sent + 7]
                self.t.send(self.tx_id, bytes([(PCI_CF << 4) | (sn & 0x0F)]) + chunk)
                sent += len(chunk)
                sn = (sn + 1) & 0x0F
                count += 1
                if stmin:
                    time.sleep(_stmin_to_seconds(stmin))

    def recv(self) -> bytes:
        frame = self._recv_frame()
        ptype = frame[0] >> 4
        if ptype == PCI_SF:
            length = frame[0] & 0x0F
            return frame[1:1 + length]
        if ptype == PCI_FF:
            length = ((frame[0] & 0x0F) << 8) | frame[1]
            buf = bytearray(frame[2:8])
            # send Flow Control: clear to send
            self.t.send(self.tx_id, bytes([(PCI_FC << 4) | FC_CTS, self.block_size, self.st_min]))
            sn = 1
            while len(buf) < length:
                cf = self._recv_frame()
                if (cf[0] >> 4) != PCI_CF:
                    raise RuntimeError("expected CF, got 0x%02X" % cf[0])
                buf += cf[1:8]
            return bytes(buf[:length])
        raise RuntimeError("unexpected ISO-TP frame 0x%02X" % frame[0])

    def close(self):
        self.t.close()


def _stmin_to_seconds(stmin):
    if stmin <= 0x7F:
        return stmin / 1000.0            # 0-127 ms
    if 0xF1 <= stmin <= 0xF9:
        return (stmin - 0xF0) / 10000.0  # 100-900 us
    return 0.0


# --- self-test (no CAN hardware needed) ---------------------------------------
def _selftest():
    """Exercise SF and multi-frame transfer over the in-memory loopback."""
    import threading

    pair = LoopbackPair()
    server = IsoTpSocket(pair.a, tx_id=0x7E8, rx_id=0x7E0)  # ECU
    client = IsoTpSocket(pair.b, tx_id=0x7E0, rx_id=0x7E8)  # tester

    results = {}

    def echo_server():
        # 1) single-frame request -> single-frame reply
        req = server.recv()
        server.send(b"\x50" + req)             # fake positive response
        # 2) big request (multi-frame) -> echo its length back, then the data
        big = server.recv()
        results["server_rx_len"] = len(big)
        server.send(big)                        # echo the whole payload back (multi-frame)

    th = threading.Thread(target=echo_server)
    th.start()

    client.send(bytes([0x10, 0x03]))            # SF
    r1 = client.recv()
    assert r1 == b"\x50\x10\x03", r1

    blob = bytes(range(256)) * 2                # 512 bytes -> forces FF/CF
    client.send(blob)
    r2 = client.recv()
    th.join()
    assert results["server_rx_len"] == 512, results
    assert r2 == blob, "multi-frame round-trip mismatch"
    print("[isotp selftest] SF ok; multi-frame %dB round-trip ok" % len(blob))


if __name__ == "__main__":
    _selftest()
