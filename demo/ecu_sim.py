#!/usr/bin/env python3
"""
ecu_sim.py -- Minimal simulated automotive ECU for the SaTC 2027 UDS/DoIP paper demo.

Runs on the BeagleBone Black (the "ECU under test"). Speaks a deliberately small
subset of DoIP (ISO 13400-2) over TCP and UDS (ISO 14229) on top of it:

    0x10  DiagnosticSessionControl
    0x27  SecurityAccess            (requestSeed / sendKey)  <-- the target
    0x11  ECUReset
    0x31  RoutineControl            (gated: only works after 0x27 unlock)

SECURITY LEVEL is configurable so ONE codebase yields the whole results table.
All "weak" algorithms here are our own inventions for teaching -- NO proprietary
or OEM seed-key algorithm is used or implied. This is a self-owned test target.

    W1  fixed-seed        ECU always returns the same seed -> key is constant -> replay
    W2  short-keyspace    16-bit key -> brute force the key directly (65,536 guesses)
    W3  weak-algo         key = seed XOR secret -> recover secret from ONE (seed,key) pair
    W4  no-ratelimit      attempt counter + delay exist but reset on 0x11 ECUReset
    H1  hardened          random seed + HMAC key + >=128-bit secret + persistent,
                          reset-surviving attempt counter and exponential backoff

Usage:
    python3 ecu_sim.py --level W2 --port 13400
    python3 ecu_sim.py --level H1
    python3 ecu_sim.py --level W4 --delay 2.0 --max-attempts 3

Dependency-free (Python 3.8+, stdlib only). On the BBB just: python3 ecu_sim.py --level W2
"""
import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

# --- DoIP constants (ISO 13400-2), minimal subset -------------------------------
DOIP_VERSION = 0x02
DOIP_INV_VERSION = 0xFD
PT_ROUTING_ACTIVATION_REQ = 0x0005
PT_ROUTING_ACTIVATION_RES = 0x0006
PT_DIAG_MESSAGE = 0x8001
PT_DIAG_MESSAGE_ACK = 0x8002
PT_DIAG_MESSAGE_NACK = 0x8003

ECU_LOGICAL_ADDRESS = 0x1000  # the ECU's own DoIP logical address

# --- UDS constants (ISO 14229) --------------------------------------------------
SID_DSC = 0x10          # DiagnosticSessionControl
SID_ECU_RESET = 0x11    # ECUReset
SID_SECURITY_ACCESS = 0x27
SID_AUTHENTICATION = 0x29   # ISO 14229-1:2020 Authentication service (Defense 2)
SID_ROUTINE_CONTROL = 0x31
POS_RESP_OFFSET = 0x40  # positive response SID = request SID + 0x40

# Negative Response Codes we use
NRC_SUB_FUNCTION_NOT_SUPPORTED = 0x12
NRC_SECURITY_ACCESS_DENIED = 0x33
NRC_INVALID_KEY = 0x35
NRC_EXCEEDED_ATTEMPTS = 0x36
NRC_TIME_DELAY_NOT_EXPIRED = 0x37


def nrc(request_sid: int, code: int) -> bytes:
    """Build a UDS negative response: 0x7F <SID> <NRC>."""
    return bytes([0x7F, request_sid, code])


class Ecu:
    """A tiny UDS state machine with a configurable SecurityAccess weakness."""

    def __init__(self, level: str, secret: bytes, delay: float, max_attempts: int,
                 authenticator=None):
        self.level = level
        self.secret = secret
        self.delay = delay
        self.max_attempts = max_attempts
        self.auth = authenticator  # 0x29 Authentication service (Defense 2), optional
        # security state
        self.unlocked = False
        self.pending_seed = None
        # anti-brute-force state. For W4 these live here and are wiped by 0x11.
        # For H1 they are "persistent" (survive reset) -- we model that with a flag.
        self.attempts = 0
        self.locked_until = 0.0

    # -- SecurityAccess helpers --------------------------------------------------
    def _make_seed(self) -> bytes:
        if self.level == "W1":                       # fixed seed
            return b"\x11\x22"
        if self.level == "W2":                       # 16-bit space, random seed
            return os.urandom(2)
        if self.level == "W3":                       # weak algo, seed length = secret
            return os.urandom(len(self.secret))
        # H1: fresh 16-byte random challenge every session
        return os.urandom(16)

    def _expected_key(self, seed: bytes) -> bytes:
        if self.level in ("W1", "W2"):
            # key = low 16 bits of (seed_as_int + secret_as_int), trivially small space
            s = int.from_bytes(seed.ljust(2, b"\x00")[:2], "big")
            k = (s + int.from_bytes(self.secret[:2], "big")) & 0xFFFF
            return k.to_bytes(2, "big")
        if self.level == "W3":
            # key = seed XOR secret  -> one (seed,key) pair reveals secret
            return bytes(a ^ b for a, b in zip(seed, self.secret))
        # H1: key = HMAC-SHA256(secret, seed) truncated to 16 bytes.
        # (A production ECU would use AES-CMAC in its HSM; HMAC keeps this stdlib-only.)
        return hmac.new(self.secret, seed, hashlib.sha256).digest()[:16]

    def _reset_security(self, hard_reset: bool):
        self.unlocked = False
        self.pending_seed = None
        if self.level == "H1" and not hard_reset:
            return
        if self.level == "W4" or hard_reset:
            # W4's whole point: ECUReset wipes the lockout. H1 keeps it.
            if self.level != "H1":
                self.attempts = 0
                self.locked_until = 0.0

    # -- UDS service dispatch ----------------------------------------------------
    def handle_uds(self, data: bytes) -> bytes:
        if not data:
            return nrc(0x00, NRC_SUB_FUNCTION_NOT_SUPPORTED)
        sid = data[0]
        if sid == SID_DSC:
            # accept any session, echo subfunction
            sub = data[1] if len(data) > 1 else 0x01
            return bytes([SID_DSC + POS_RESP_OFFSET, sub, 0x00, 0x32, 0x01, 0xF4])
        if sid == SID_ECU_RESET:
            self._reset_security(hard_reset=False)
            sub = data[1] if len(data) > 1 else 0x01
            return bytes([SID_ECU_RESET + POS_RESP_OFFSET, sub])
        if sid == SID_SECURITY_ACCESS:
            return self.handle_security_access(data)
        if sid == SID_AUTHENTICATION:
            if self.auth is None:
                return nrc(SID_AUTHENTICATION, NRC_SUB_FUNCTION_NOT_SUPPORTED)
            return self.auth.handle(data)
        if sid == SID_ROUTINE_CONTROL:
            authed = (self.auth is not None and self.auth.authenticated)
            if not (self.unlocked or authed):
                return nrc(SID_ROUTINE_CONTROL, NRC_SECURITY_ACCESS_DENIED)
            # pretend to start a routine (e.g. a flash erase) -- gated behind 0x27/0x29
            sub = data[1] if len(data) > 1 else 0x01
            rid = data[2:4] if len(data) >= 4 else b"\xF0\x00"
            return bytes([SID_ROUTINE_CONTROL + POS_RESP_OFFSET, sub]) + rid
        return nrc(sid, NRC_SUB_FUNCTION_NOT_SUPPORTED)

    def handle_security_access(self, data: bytes) -> bytes:
        if len(data) < 2:
            return nrc(SID_SECURITY_ACCESS, NRC_SUB_FUNCTION_NOT_SUPPORTED)
        sub = data[1]
        now = time.time()

        # lockout / delay enforcement (meaningful for H1; bypassable for W4 via 0x11)
        if self.locked_until and now < self.locked_until:
            return nrc(SID_SECURITY_ACCESS, NRC_TIME_DELAY_NOT_EXPIRED)
        if self.max_attempts and self.attempts >= self.max_attempts:
            return nrc(SID_SECURITY_ACCESS, NRC_EXCEEDED_ATTEMPTS)

        if sub % 2 == 1:
            # requestSeed (odd subfunction, e.g. 0x01)
            seed = self._make_seed()
            self.pending_seed = seed
            return bytes([SID_SECURITY_ACCESS + POS_RESP_OFFSET, sub]) + seed

        # sendKey (even subfunction, e.g. 0x02)
        if self.pending_seed is None:
            return nrc(SID_SECURITY_ACCESS, NRC_SECURITY_ACCESS_DENIED)
        key = data[2:]
        expected = self._expected_key(self.pending_seed)
        if key == expected:
            self.unlocked = True
            self.attempts = 0
            return bytes([SID_SECURITY_ACCESS + POS_RESP_OFFSET, sub])
        # wrong key: count it, maybe start a delay
        self.attempts += 1
        if self.delay and self.attempts >= max(1, self.max_attempts):
            self.locked_until = now + self.delay * (2 ** (self.attempts - self.max_attempts))
        return nrc(SID_SECURITY_ACCESS, NRC_INVALID_KEY)


# --- DoIP framing ---------------------------------------------------------------
def doip_frame(payload_type: int, payload: bytes) -> bytes:
    header = struct.pack(">BBHI", DOIP_VERSION, DOIP_INV_VERSION,
                         payload_type, len(payload))
    return header + payload


def recv_doip(conn: socket.socket):
    """Read one DoIP message. Returns (payload_type, payload) or None on close."""
    header = _recv_exact(conn, 8)
    if header is None:
        return None
    _, _, ptype, plen = struct.unpack(">BBHI", header)
    payload = _recv_exact(conn, plen) if plen else b""
    if payload is None:
        return None
    return ptype, payload


def _recv_exact(conn: socket.socket, n: int):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def serve(ecu: Ecu, host: str, port: int, ssl_ctx=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    mode = "DoIP/UDS over TLS" if ssl_ctx else "DoIP/UDS"
    print("[ecu] level=%s listening on %s:%s (%s)" % (ecu.level, host, port, mode))
    while True:
        raw, addr = srv.accept()
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        print("[ecu] connection from %s" % (addr,))
        try:
            conn = ssl_ctx.wrap_socket(raw, server_side=True) if ssl_ctx else raw
        except Exception as e:
            print("[ecu] TLS handshake failed: %s" % (e,))
            raw.close()
            continue
        try:
            handle_connection(ecu, conn)
        except (ConnectionError, struct.error, OSError) as e:
            print("[ecu] connection error: %s" % (e,))
        finally:
            conn.close()


def handle_connection(ecu: Ecu, conn: socket.socket):
    tester_addr = 0x0E80
    # A new transport connection is a new diagnostic session: drop any prior
    # SecurityAccess unlock and 0x29 authentication so state never leaks across
    # sessions (otherwise a later tester inherits an earlier one's privileges).
    ecu.unlocked = False
    ecu.pending_seed = None
    if ecu.auth is not None:
        ecu.auth.authenticated = False
        ecu.auth.challenge = None
    while True:
        msg = recv_doip(conn)
        if msg is None:
            return
        ptype, payload = msg
        if ptype == PT_ROUTING_ACTIVATION_REQ:
            # [source addr(2)][activation type(1)][reserved(4)]
            src = payload[0:2] if len(payload) >= 2 else b"\x0E\x80"
            tester_addr = int.from_bytes(src, "big")
            res = src + struct.pack(">H", ECU_LOGICAL_ADDRESS) + bytes([0x10]) + b"\x00\x00\x00\x00"
            conn.sendall(doip_frame(PT_ROUTING_ACTIVATION_RES, res))
        elif ptype == PT_DIAG_MESSAGE:
            # [source addr(2)][target addr(2)][uds...]
            src = payload[0:2]
            uds = payload[4:]
            # positive ack that we received the diagnostic message
            ack = struct.pack(">HH", ECU_LOGICAL_ADDRESS, tester_addr) + bytes([0x00])
            conn.sendall(doip_frame(PT_DIAG_MESSAGE_ACK, ack))
            # process UDS and send the response as a diagnostic message
            resp = ecu.handle_uds(uds)
            out = struct.pack(">HH", ECU_LOGICAL_ADDRESS, tester_addr) + resp
            conn.sendall(doip_frame(PT_DIAG_MESSAGE, out))
        else:
            # ignore vehicle-discovery etc. in this minimal target
            pass


def main():
    ap = argparse.ArgumentParser(description="Simulated UDS/DoIP ECU (teaching target)")
    ap.add_argument("--level", default="W2",
                    choices=["W1", "W2", "W3", "W4", "H1"],
                    help="security weakness level (see module docstring)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=13400)
    ap.add_argument("--delay", type=float, default=0.0,
                    help="base inter-attempt delay seconds (lockout). 0 = none")
    ap.add_argument("--max-attempts", type=int, default=0,
                    help="attempts before lockout/exceeded. 0 = unlimited")
    ap.add_argument("--secret-hex", default=None,
                    help="override the ECU secret (hex). Default: per-level sane size")
    ap.add_argument("--auth", action="store_true",
                    help="enable UDS 0x29 Authentication service (Defense 2). Needs --ca")
    ap.add_argument("--ca", default="pki/ca.crt",
                    help="trusted CA cert for 0x29 tester verification")
    ap.add_argument("--tls", action="store_true",
                    help="wrap DoIP in TLS (Defense 3). Needs --tls-cert/--tls-key")
    ap.add_argument("--tls-cert", default="pki/ecu.crt")
    ap.add_argument("--tls-key", default="pki/ecu.key")
    ap.add_argument("--tls-client-ca", default=None,
                    help="require & verify client certs (mutual TLS) against this CA")
    args = ap.parse_args()

    if args.secret_hex:
        secret = bytes.fromhex(args.secret_hex)
    elif args.level in ("W1", "W2"):
        secret = b"\xAB\xCD"                 # 16-bit effective secret
    elif args.level == "W3":
        secret = b"\xDE\xAD\xBE\xEF"         # recoverable from one pair
    else:
        secret = os.urandom(16)              # H1: 128-bit

    authenticator = None
    if args.auth:
        import auth29  # lazy import: only needed in secure mode (requires cryptography)
        authenticator = auth29.Authenticator(auth29.load_ca(args.ca))
        print("[ecu] 0x29 Authentication enabled (trusting CA %s)" % (args.ca,))

    ssl_ctx = None
    if args.tls:
        import ssl
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=args.tls_cert, keyfile=args.tls_key)
        if args.tls_client_ca:
            ssl_ctx.verify_mode = ssl.CERT_REQUIRED
            ssl_ctx.load_verify_locations(cafile=args.tls_client_ca)
            print("[ecu] mutual TLS: requiring client certs signed by %s" % (args.tls_client_ca,))

    ecu = Ecu(args.level, secret, args.delay, args.max_attempts, authenticator)
    try:
        serve(ecu, args.host, args.port, ssl_ctx)
    except KeyboardInterrupt:
        print("\n[ecu] shutting down")
        sys.exit(0)


if __name__ == "__main__":
    main()
