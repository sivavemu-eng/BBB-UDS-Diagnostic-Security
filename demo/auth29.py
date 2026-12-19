#!/usr/bin/env python3
"""
auth29.py -- helpers for UDS service 0x29 (Authentication, ISO 14229-1:2020).

Implements a simplified certificate challenge-response modelling the APCE flow:

    tester --> requestChallenge            : ECU returns a fresh random challenge
    ECU    --> challenge
    tester --> proofOfOwnership            : tester sends its CA-issued certificate
               (cert || signature)           plus an ECDSA signature over the challenge
    ECU verifies: (a) tester cert chains to the trusted CA, (b) signature over the
                  exact challenge verifies under the cert's public key, (c) challenge
                  is the one this session issued (freshness -> no replay).

Maps to real 0x29 subfunctions (we use compact numbers and note the mapping):
    0x01  requestChallenge        (~ requestChallengeForAuthentication, ISO sub 0x05)
    0x02  sendProofOfOwnership     (~ verifyProofOfOwnershipUnidirectional, ISO sub 0x06)

Why this beats seed-key: no shared secret in the ECU, per-tester identity, revocable
certs, and a fresh challenge each session so a captured proof cannot be replayed.

Requires `cryptography`.
"""
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.exceptions import InvalidSignature

SID_AUTHENTICATION = 0x29
SUB_REQUEST_CHALLENGE = 0x01
SUB_SEND_PROOF = 0x02

# UDS NRCs reused for auth failures
NRC_AUTHENTICATION_REQUIRED = 0x34  # (demo) generic auth failure / denied
NRC_CERT_VERIFICATION_FAILED = 0x50  # demo-local code for "cert/sig rejected"


def load_ca(ca_path):
    with open(ca_path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def load_cert(path):
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def load_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def verify_cert_against_ca(cert: x509.Certificate, ca: x509.Certificate) -> bool:
    """Check the tester cert was signed by the CA's private key (single-level chain)."""
    try:
        ca_pub = ca.public_key()
        ca_pub.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
        return True
    except (InvalidSignature, Exception):
        return False


def verify_proof(cert: x509.Certificate, challenge: bytes, signature: bytes) -> bool:
    """Verify an ECDSA signature over the challenge under the cert's public key."""
    try:
        cert.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def sign_challenge(private_key, challenge: bytes) -> bytes:
    """Tester side: sign the ECU's challenge."""
    return private_key.sign(challenge, ec.ECDSA(hashes.SHA256()))


def pack_proof(cert: x509.Certificate, signature: bytes) -> bytes:
    """Wire format for the proof payload: [certlen(2)][certDER][siglen(2)][sig]."""
    der = cert.public_bytes(serialization.Encoding.DER)
    return struct.pack(">H", len(der)) + der + struct.pack(">H", len(signature)) + signature


def unpack_proof(blob: bytes):
    """Parse [certlen(2)][certDER][siglen(2)][sig]. Returns (cert, signature)."""
    certlen = struct.unpack(">H", blob[:2])[0]
    der = blob[2:2 + certlen]
    off = 2 + certlen
    siglen = struct.unpack(">H", blob[off:off + 2])[0]
    sig = blob[off + 2:off + 2 + siglen]
    cert = x509.load_der_x509_certificate(der)
    return cert, sig


class Authenticator:
    """ECU-side 0x29 state: holds the trusted CA and the per-session challenge."""

    def __init__(self, ca_cert: x509.Certificate):
        self.ca = ca_cert
        self.challenge = None
        self.authenticated = False

    def handle(self, data: bytes):
        """Process a 0x29 request; return the UDS response bytes."""
        import os
        if len(data) < 2:
            return bytes([0x7F, SID_AUTHENTICATION, NRC_AUTHENTICATION_REQUIRED])
        sub = data[1]
        if sub == SUB_REQUEST_CHALLENGE:
            self.challenge = os.urandom(32)
            return bytes([SID_AUTHENTICATION + 0x40, sub]) + self.challenge
        if sub == SUB_SEND_PROOF:
            if self.challenge is None:
                return bytes([0x7F, SID_AUTHENTICATION, NRC_AUTHENTICATION_REQUIRED])
            try:
                cert, sig = unpack_proof(data[2:])
            except Exception:
                return bytes([0x7F, SID_AUTHENTICATION, NRC_CERT_VERIFICATION_FAILED])
            if not verify_cert_against_ca(cert, self.ca):
                return bytes([0x7F, SID_AUTHENTICATION, NRC_CERT_VERIFICATION_FAILED])
            if not verify_proof(cert, self.challenge, sig):
                return bytes([0x7F, SID_AUTHENTICATION, NRC_CERT_VERIFICATION_FAILED])
            self.authenticated = True
            self.challenge = None  # consume -> no replay
            return bytes([SID_AUTHENTICATION + 0x40, sub, 0x00])  # 0x00 = authenticated
        return bytes([0x7F, SID_AUTHENTICATION, NRC_AUTHENTICATION_REQUIRED])
