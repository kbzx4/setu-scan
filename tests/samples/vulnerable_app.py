"""Deliberately vulnerable sample. Never imported or run: it is only input for the scanner."""

import hashlib
import os
import ssl

import jwt
from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ecdsa import NIST256p, SigningKey

KEY_BITS = 2048


def hash_pin(pin: str) -> str:
    return hashlib.md5(pin.encode()).hexdigest()  # CRITICAL: broken hash


def legacy_checksum(data: bytes) -> bytes:
    return hashlib.new("sha1", data).digest()  # CRITICAL: broken hash


def encrypt_card(card: bytes) -> bytes:
    cipher = AES.new(b"0123456789abcdef", AES.MODE_ECB)  # CRITICAL: ECB mode
    return cipher.encrypt(card)


def make_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # HIGH


def wrap_key(public_key: rsa.RSAPublicKey, secret: bytes) -> bytes:
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    return public_key.encrypt(secret, oaep)  # CRITICAL: harvest now, decrypt later


def make_ec_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())  # HIGH


def sign_upi_request(payload: bytes) -> bytes:
    return SigningKey.generate(curve=NIST256p).sign(payload)  # HIGH


def issue_token(claims: dict, key: str) -> str:
    return jwt.encode(claims, key, algorithm="RS256")  # HIGH


def legacy_context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)  # CRITICAL: older than TLS 1.3


def encrypt_statement(data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(os.urandom(32)).encrypt(nonce, data, None)  # COMPLIANT


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()  # COMPLIANT
