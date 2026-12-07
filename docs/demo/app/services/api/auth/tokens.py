"""Issue and verify API session tokens."""
from cryptography.hazmat.primitives.asymmetric import rsa, ec


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def new_device_key():
    return ec.generate_private_key(ec.SECP256R1())
