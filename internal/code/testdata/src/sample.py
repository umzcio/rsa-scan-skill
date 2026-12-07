import os
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
xk = X25519PrivateKey.generate()
ek = Ed25519PrivateKey.generate()
params = dh.generate_parameters(generator=2, key_size=2048)
from Crypto.PublicKey import RSA
