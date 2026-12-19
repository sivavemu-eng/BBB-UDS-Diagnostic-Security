# Bench runbook — capturing the real numbers for the paper

Hardware (shiv's bench, no employer kit):
- **Ubuntu** desktop, USB-CAN adapter → `can0`, cabled via SN65HVD230 transceiver to the BBB.
- **BeagleBone Black**, DCAN1 → `can1` at 500 kbit/s (`bbb_can_up.sh`).
- CAN link: Ubuntu `can0` ↔ BBB `can1`, both 500 kbit/s.
- DoIP path (optional, no extra HW): over the 192.168.100.x Ethernet already set up.

Copy this `demo/` folder to **both** machines (same files). The core seed-key attack is
**stdlib-only** and runs fine on the BBB (Python 3.4). The 0x29/TLS defenses need
`cryptography`, which installs cleanly on Ubuntu (`pip3 install cryptography`) but **not on
the BBB's old Python 3.4** — see the crypto note at the end for how we still get the
Cortex-A8 number.

## Measured bench facts (from `ids-paper/results/bench_capacity.md`, 2026-12-05)
- BBB = Debian 8 (Jessie), **kernel 4.4.9-ti-r25**, so **no in-tree `can-isotp`** (that
  arrived in Linux 5.10) — exactly why `isotp_can.py` does ISO-TP in userspace.
- Classic CAN @ 500 kbit/s, 120 Ω both ends. The BBB receives a **saturated bus
  (~5,235 frames/s, ~190 µs/frame) with zero loss**, so the platform is not the bottleneck.
- **Expectation for the brute-force result:** the attack is request→response serialized
  (each `sendKey` ≈ 2 frames + ECU processing), so the rate is bounded by round-trip
  latency, not bus throughput — expect a few hundred to ~1–2k guesses/s over CAN, i.e. the
  full 16-bit space in **tens of seconds** (vs ~3.5 s on DoIP/Ethernet). That CAN-vs-DoIP
  contrast is itself a reportable result.

## 0. Bring the buses up
```bash
# Ubuntu
sudo bash /mnt/project-files/ids-paper/bench/ubuntu_share.sh   # also brings can0 up @500k
# BBB
sudo bash /mnt/project-files/ids-paper/bench/bbb_can_up.sh     # can1 @500k
candump can1        # on BBB, sanity: should see frames when Ubuntu sends
```

## 1. Generate the PKI once (Ubuntu)
```bash
cd demo && python3 make_pki.py      # writes pki/ (CA, ecu, tester, rogue)
# copy demo/pki/ to the BBB too if you run --auth on the BBB
```

## 2. Capture Table II — ATTACKS over CAN
Run the ECU on the BBB, the attacker on Ubuntu. Record attempts + wall-clock the script prints.

```bash
# --- W2: brute force a 16-bit key over CAN ---
# BBB:
python3 uds_can.py --role ecu    --iface can1 --level W2
# Ubuntu:
python3 uds_can.py --role attack --iface can0 --attack bruteforce      # prints attempts, time, keys/s

# --- W1: replay a fixed-seed key in a fresh session ---
# BBB:
python3 uds_can.py --role ecu    --iface can1 --level W1
# Ubuntu:
python3 uds_can.py --role attack --iface can0 --attack replay

# --- W4: lockout bypass via ECUReset (optional) ---
# BBB:
python3 ecu_sim.py  # (DoIP side has --delay/--max-attempts knobs; for CAN add them to uds_can if needed)
```
Record for each: key space, attempts to unlock, wall-clock, and effective keys/s on the
500 kbit/s bus. (On CAN the attack is bounded by ISO-TP round-trip latency, which is the
honest number to report — it will be far slower than the DoIP/Ethernet figure, and that
contrast is itself a result.)

## 3. Capture Table II — DEFENSE (0x29) over CAN
```bash
# BBB (ECU with 0x29 enabled):
python3 uds_can.py --role ecu  --iface can1 --level H1 --auth
# Ubuntu (legitimate tester authenticates):
python3 uds_can.py --role auth --iface can0 --flow auth29     # prints auth time + gated-routine ok
# Ubuntu (rogue cert must be rejected):
python3 uds_can.py --role auth --iface can0 --flow rogue29
```
Record: 0x29 end-to-end auth time over CAN (includes the multi-frame certificate transfer
over ISO-TP + the ECDSA verify on the BBB's Cortex-A8), and that the rogue cert is rejected.

## 4. Capture the DoIP comparison numbers (Ethernet, optional but nice)
On the BBB run the DoIP ECU; on Ubuntu run the DoIP tester:
```bash
# BBB:
python3 ecu_sim.py --level W2                      # DoIP brute target
python3 ecu_sim.py --level H1 --auth               # 0x29 over DoIP
python3 ecu_sim.py --level H1 --tls                # DoIP-over-TLS
# Ubuntu:
python3 attacker.py      --target 192.168.100.2 --attack bruteforce
python3 secure_tester.py --target 192.168.100.2 --flow auth29
python3 secure_tester.py --target 192.168.100.2 --flow tls          # TLS handshake time on BBB
python3 secure_tester.py --target 192.168.100.2 --port 13400 --flow bench --iterations 50
```

## 5. What to send back for the paper
A short text/CSV with, per row: transport (CAN vs DoIP), scenario (W1/W2/W3/H1/0x29/TLS),
key space, attempts, wall-clock, auth/handshake ms. Paste it here and I'll drop it straight
into Table II and tune the discussion.

---
### Note: getting the ECDSA / 0x29 cost on the BBB (important for honest numbers)
The BBB's Cortex-A8 has no crypto accelerator, so ECDSA P-256 is **much** slower than on the
x86 — that gap is the paper's trade-off result. But the BBB's Python is 3.4, so modern
`cryptography` won't install there, and we can't run `uds_can.py --role ecu --auth` directly
on the BBB. We get the number a cleaner way, using the BBB's **native OpenSSL** (no Python):

```bash
# On the BBB — raw P-256 primitive cost on the Cortex-A8 (verifies/sec and sign/sec):
openssl speed ecdsap256      # if that name is rejected on the old OpenSSL, use:
openssl speed ecdsa          # runs all curves; read the nistp256 / 256-bit row
openssl version              # record the exact OpenSSL version for the paper
```
Report plan for Section V:
1. **Primitive cost on the real Cortex-A8** from `openssl speed ecdsap256` (ms per verify /
   per sign) — this is the honest "constrained-ECU crypto cost."
2. **End-to-end 0x29 protocol time** from `uds_can.py --role auth` with the **ECU on Ubuntu**
   (works today), stated plainly as "protocol on x86; per-verify primitive benchmarked on the
   BBB Cortex-A8 (above)." That combination is defensible and avoids overstating.

Optional (only if you want the full protocol on the BBB): I can write a ~30-line C program
against the BBB's `libssl` that does challenge→sign/verify and times it, so the whole 0x29
exchange runs on the Cortex-A8. Say the word and I'll provide it.
