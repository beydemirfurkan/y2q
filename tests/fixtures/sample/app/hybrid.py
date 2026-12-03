from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from kyber_py.ml_kem import ML_KEM_768


def hybrid_keypair():
    classical = X25519PrivateKey.generate()
    ek, dk = ML_KEM_768.keygen()
    return classical, ek, dk
