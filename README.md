# BBB-UDS-Diagnostic-Security

Attacking UDS SecurityAccess (0x27) seed-key over CAN and DoIP, and defending with the
ISO 14229 Authentication service (0x29) and DoIP-over-TLS.

This repository is the demonstrator and bench artifact for the SaTC 2027 paper on UDS
0x27 seed-key weaknesses and the 0x29 / DoIP-over-TLS defenses. The same attacks and the
same 0x29 defense run over two transports:

- **ISO-TP over classic CAN** (`demo/uds_can.py`, userspace ISO-TP on raw SocketCAN, so it
  works on old kernels without the in-tree `can-isotp` module), and
- **DoIP over Ethernet** (`demo/ecu_sim.py` + `demo/attacker.py` / `demo/secure_tester.py`).

> **Ethics.** Everything here attacks our **own simulated ECU** using **our own invented**
> weak algorithms. No proprietary/OEM seed-key algorithm, vehicle, or third-party system is
> used or targeted. Do not point these tools at any real vehicle.

## Bench

- **Tester / attacker:** Ubuntu desktop with a USB-CAN adapter (`can0`).
- **ECU under test:** BeagleBone Black (Cortex-A8, Debian 8, kernel 4.4), DCAN1 (`can1`)
  via an SN65HVD230 transceiver.
- Classic CAN at 500 kbit/s, 120 Ω termination at both ends. DoIP runs over the Ethernet
  link between the two boxes.

Full step-by-step commands for reproducing the paper's numbers are in
[`BENCH_RUNBOOK.md`](BENCH_RUNBOOK.md).

## Files (`demo/`)

| File | Purpose |
|------|---------|
| `uds_can.py` | UDS over ISO-TP/CAN: ECU, attacks (brute / replay / known-plaintext), 0x29 flows, `--selftest` loopback |
| `isotp_can.py` | Minimal userspace ISO-TP (ISO 15765-2) over raw SocketCAN |
| `ecu_sim.py` | Minimal DoIP + UDS ECU with configurable 0x27 weakness, optional `--auth` (0x29) and `--tls` (DoIP-over-TLS) |
| `attacker.py` | Brute-force / known-plaintext / replay / lockout-bypass attacks over DoIP |
| `secure_tester.py` | Legitimate 0x29 / TLS tester, negative cases (rogue cert, mutual-TLS rogue) and timing benchmarks |
| `auth29.py` | UDS 0x29 certificate challenge-response helpers (ECDSA P-256) |
| `make_pki.py` | Generates the demo PKI (CA, ECU, legitimate tester, rogue) into `pki/` |

The attacks (W1-W4, H1) are **Python stdlib only** and run on the BBB's Python 3.4. The
defenses (`--auth`, `--tls`, `secure_tester.py`, `make_pki.py`) need
`pip install cryptography`.

## Security levels

| Level | Weakness | Attack that breaks it |
|-------|----------|-----------------------|
| `W1` | Fixed seed, so constant key | **Replay** (key reused in any session) |
| `W2` | 16-bit key space | **Brute force** (65,536 guesses) |
| `W3` | `key = seed XOR secret` | **Known-plaintext** (one pair reveals the secret) |
| `W4` | Lockout resets on ECUReset | **Brute force + `--reset-every`** bypass |
| `H1` | Random seed, HMAC key, 128-bit secret, persistent exponential lockout | none of the above |
| `H1 --auth` | 0x29 certificate authentication (ECDSA P-256) | seed-key attack class does not apply |

## Quick start

```bash
cd demo
python3 make_pki.py                 # once; writes pki/ (needs `cryptography`)
python3 uds_can.py --selftest       # in-memory CAN loopback: all attacks + 0x29, no hardware
```

### Over CAN (BBB = ECU, Ubuntu = tester)

```bash
# BBB
python3 uds_can.py --role ecu    --iface can1 --level W2
# Ubuntu
python3 uds_can.py --role attack --iface can0 --attack bruteforce

# 0x29 defense
python3 uds_can.py --role ecu  --iface can1 --level H1 --auth     # BBB
python3 uds_can.py --role auth --iface can0 --flow auth29         # Ubuntu: legit tester
python3 uds_can.py --role auth --iface can0 --flow rogue29        # Ubuntu: rogue cert rejected
```

### Over DoIP

```bash
python3 ecu_sim.py --level W2 --port 13400
python3 attacker.py --target <ecu-ip> --attack bruteforce --keybits 16
python3 attacker.py --target <ecu-ip> --attack replay            # against --level W1

python3 ecu_sim.py --level W4 --delay 1.0 --max-attempts 3
python3 attacker.py --target <ecu-ip> --attack bruteforce --reset-every

python3 ecu_sim.py --level H1 --auth
python3 secure_tester.py --target <ecu-ip> --flow auth29
python3 secure_tester.py --target <ecu-ip> --flow rogue29

python3 ecu_sim.py --level H1 --tls [--tls-client-ca pki/ca.crt]
python3 secure_tester.py --target <ecu-ip> --flow tls
```

## Results (as reported in the paper)

| Scenario | Transport | Attempts | Time |
|----------|-----------|----------|------|
| W2 brute force (16-bit) | ISO-TP/CAN, 500 kbit/s, BBB | 59,378 | 66.8 s (889 sendKey/s) |
| W2 brute force (16-bit) | DoIP/Ethernet, x86 host | ≤ 65,536 | ~3.5 s |
| W1 replay (fixed seed) | CAN + DoIP | 1 (reused) | < 1 s |
| W3 known-plaintext | CAN + DoIP | 1 pair | < 1 s |
| W4 lockout bypass | DoIP | unbounded | n/a |
| H1 hardened 0x27 | both | attacks fail | |
| 0x29 authentication | both | attacks N/A | |

Defense cost:

- ECDSA P-256 verify: ~0.046 ms on x86 vs **~6.1 ms on the BBB Cortex-A8** (no crypto
  accelerator); sign ~1.4 ms on the BBB.
- End-to-end 0x29 authentication over DoIP incl. certificate transfer: ~5.6 ms (x86 host).
- DoIP-over-TLS 1.3 handshake: ~1.0 ms (x86 host).

0x29 runs once per diagnostic session, so even the Cortex-A8 cost is negligible.

## Notes

- The ECUs serve one tester connection at a time; each new connection is a new diagnostic
  session, and any previous unlock or 0x29 authentication is cleared.
- DoIP here is a minimal teaching subset: routing activation (0x0005/0x0006) and diagnostic
  message (0x8001/0x8002).
- The BBB has no productized TEE, so the 0x29 private key sits in regular storage. Anchoring
  it in a TEE/HSM is discussed in the paper as future work.
- `pki/` is generated locally and is not committed.

## License

GPL-3.0. See [`LICENSE`](LICENSE).
