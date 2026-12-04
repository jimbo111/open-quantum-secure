# Fixture for the PyCryptodome PKCS1_v1_5 rules: the same name is a signature
# scheme when imported from Crypto.Signature. See sample.go for the
# `want:` / `nohit:` marker format.
from Crypto.Signature import PKCS1_v1_5

signer = PKCS1_v1_5.new(rsa_key)  # want: crypto-python-pycryptodome-rsa-signature => RSA prim=signature | nohit: crypto-python-pycryptodome-rsa-cipher
