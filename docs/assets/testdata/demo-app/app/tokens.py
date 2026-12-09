"""Demo fixture for the README terminal capture. Deliberately weak: do not copy."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec, rsa


def new_session_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
