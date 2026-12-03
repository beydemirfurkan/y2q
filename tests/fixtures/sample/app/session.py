from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
import jwt

# rsa.generate_private_key is only used for the legacy tenant
signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def shared_secret(private_key, peer_public_key):
    return private_key.exchange(ec.ECDH(), peer_public_key)


def wrap(public_key, data):
    return public_key.encrypt(data, padding.OAEP(mgf=None, algorithm=None, label=None))


def token(payload):
    return jwt.encode(payload, signing_key, algorithm="RS256")
