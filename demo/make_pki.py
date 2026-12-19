#!/usr/bin/env python3
"""
make_pki.py -- generate a small demo PKI for the SaTC 2027 paper.

Creates, under ./pki/ :
    ca.key / ca.crt            self-signed demo Certificate Authority (ECDSA P-256)
    ecu.key / ecu.crt          the ECU's identity cert (signed by CA) -- also used for DoIP-TLS server
    tester.key / tester.crt    a legitimate diagnostic tester cert (signed by CA)
    rogue.key / rogue.crt      a self-signed cert NOT chaining to the CA (the attacker)

This models ISO 14229-1:2020 service 0x29 (Authentication): a tester proves possession
of a CA-issued credential, instead of sharing a symmetric seed-key secret.

All keys are freshly generated here -- nothing proprietary. Requires `cryptography`.

Usage:  python3 make_pki.py
"""
import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PKI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pki")


def _name(cn):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SaTC-Demo"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _write(name, key, cert):
    with open(os.path.join(PKI_DIR, f"{name}.key"), "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open(os.path.join(PKI_DIR, f"{name}.crt"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def _mk_cert(subject_cn, issuer_cn, issuer_key, subject_key, is_ca):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if subject_cn == "ecu.local":
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("ecu.local"),
                                         x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def main():
    os.makedirs(PKI_DIR, exist_ok=True)

    # CA
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_crt = _mk_cert("SaTC-Demo Root CA", "SaTC-Demo Root CA", ca_key, ca_key, is_ca=True)
    _write("ca", ca_key, ca_crt)

    # ECU identity / TLS server cert (CN ecu.local so TLS hostname check can pass)
    ecu_key = ec.generate_private_key(ec.SECP256R1())
    ecu_crt = _mk_cert("ecu.local", "SaTC-Demo Root CA", ca_key, ecu_key, is_ca=False)
    _write("ecu", ecu_key, ecu_crt)

    # Legitimate tester (the one allowed to authenticate via 0x29)
    tester_key = ec.generate_private_key(ec.SECP256R1())
    tester_crt = _mk_cert("diag-tester-01", "SaTC-Demo Root CA", ca_key, tester_key, is_ca=False)
    _write("tester", tester_key, tester_crt)

    # Rogue tester: self-signed, does NOT chain to the CA
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    rogue_crt = _mk_cert("rogue-tester", "rogue-tester", rogue_key, rogue_key, is_ca=False)
    _write("rogue", rogue_key, rogue_crt)

    print(f"[pki] wrote CA, ecu, tester, rogue to {PKI_DIR}/")


if __name__ == "__main__":
    main()
