#!/usr/bin/env python3
"""
secure_tester.py -- legitimate tester for the DEFENSES (0x29 + DoIP-TLS), plus the
negative cases that show the defenses hold. Produces the defense-side numbers
(0x29 auth time, TLS handshake time) for the paper.

Flows:
    auth29        legit tester authenticates via 0x29 (cert challenge) -> RoutineControl allowed
    rogue29       attacker with a self-signed cert tries 0x29 -> REJECTED
    tls           open DoIP over TLS, report handshake time, run a simple request
    bench         repeat auth29/TLS N times and report mean/median timings

Requires `cryptography` (for signing) and the pki/ dir (run make_pki.py first).

Usage:
    python3 secure_tester.py --target 127.0.0.1 --flow auth29
    python3 secure_tester.py --target 127.0.0.1 --flow rogue29
    python3 secure_tester.py --target 127.0.0.1 --port 3496 --flow tls
    python3 secure_tester.py --target 127.0.0.1 --flow bench --iterations 50
"""
import argparse
import os
import statistics
import time

import attacker as A
import auth29

PKI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pki")


def _p(name):
    return os.path.join(PKI, name)


def do_auth29(tester: A.DoipTester, cert_path, key_path):
    """Run the 0x29 challenge-response. Returns (authenticated: bool, seconds: float)."""
    cert = auth29.load_cert(cert_path)
    key = auth29.load_key(key_path)
    t0 = time.time()
    # requestChallenge
    r = tester.uds(bytes([auth29.SID_AUTHENTICATION, auth29.SUB_REQUEST_CHALLENGE]))
    if r[0] == 0x7F:
        return False, time.time() - t0
    challenge = r[2:]
    # sign + sendProof
    sig = auth29.sign_challenge(key, challenge)
    proof = auth29.pack_proof(cert, sig)
    r2 = tester.uds(bytes([auth29.SID_AUTHENTICATION, auth29.SUB_SEND_PROOF]) + proof)
    dt = time.time() - t0
    ok = (r2[0] == auth29.SID_AUTHENTICATION + 0x40)
    return ok, dt


def flow_auth29(args, cert="tester", key="tester"):
    t = A.DoipTester(args.target, args.port)
    ok, dt = do_auth29(t, _p(f"{cert}.crt"), _p(f"{key}.key"))
    # try the gated routine now
    routine = t.uds(bytes([0x31, 0x01, 0xF0, 0x00]))
    gated_ok = routine[0] == 0x71
    t.close()
    print(f"[auth29] authenticated={ok} in {dt*1000:.1f} ms | gated RoutineControl allowed={gated_ok}")
    return ok, dt


def flow_rogue29(args):
    """Attacker holds a self-signed cert that does not chain to the CA -> must fail."""
    t = A.DoipTester(args.target, args.port)
    ok, dt = do_auth29(t, _p("rogue.crt"), _p("rogue.key"))
    routine = t.uds(bytes([0x31, 0x01, 0xF0, 0x00]))
    denied = routine[0] == 0x7F
    t.close()
    print(f"[rogue29] rogue authenticated={ok} (want False) | RoutineControl denied={denied} (want True)")
    return ok


def flow_tls(args):
    tls = {"ca": _p("ca.crt"), "server_hostname": "ecu.local"}
    t = A.DoipTester(args.target, args.port, tls=tls)
    # a trivial request to confirm UDS works through the tunnel
    resp = t.uds(bytes([0x10, 0x01]))
    ok = resp[0] == 0x50
    print(f"[tls] handshake {t.tls_handshake_s*1000:.1f} ms | DSC through tunnel ok={ok}")
    t.close()
    return t.tls_handshake_s


def flow_bench(args):
    auth_times, tls_times = [], []
    for _ in range(args.iterations):
        t = A.DoipTester(args.target, args.port)
        ok, dt = do_auth29(t, _p("tester.crt"), _p("tester.key"))
        if ok:
            auth_times.append(dt * 1000)
        t.close()
    print(f"[bench] 0x29 auth over {len(auth_times)} runs: "
          f"mean {statistics.mean(auth_times):.1f} ms, median {statistics.median(auth_times):.1f} ms")
    if args.tls_port:
        for _ in range(args.iterations):
            tls = {"ca": _p("ca.crt"), "server_hostname": "ecu.local"}
            t = A.DoipTester(args.target, args.tls_port, tls=tls)
            tls_times.append(t.tls_handshake_s * 1000)
            t.close()
        print(f"[bench] TLS handshake over {len(tls_times)} runs: "
              f"mean {statistics.mean(tls_times):.1f} ms, median {statistics.median(tls_times):.1f} ms")


def main():
    ap = argparse.ArgumentParser(description="Legitimate 0x29/TLS tester + defense benchmarks")
    ap.add_argument("--target", required=True)
    ap.add_argument("--port", type=int, default=13400)
    ap.add_argument("--flow", required=True, choices=["auth29", "rogue29", "tls", "bench"])
    ap.add_argument("--iterations", type=int, default=50)
    ap.add_argument("--tls-port", type=int, default=None,
                    help="also benchmark TLS handshakes against this port (bench flow)")
    args = ap.parse_args()
    {"auth29": flow_auth29, "rogue29": flow_rogue29,
     "tls": flow_tls, "bench": flow_bench}[args.flow](args)


if __name__ == "__main__":
    main()
