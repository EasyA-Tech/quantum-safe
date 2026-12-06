import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519, mlkem

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: P2
ct = key.public_key().encrypt(b"x", padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))  # expect: P1
shared = x25519.X25519PrivateKey.generate()  # expect: P1
kem = mlkem.MLKEM768PrivateKey.generate()  # expect: OK
digest = hashlib.sha256(b"x").hexdigest()  # expect: none
