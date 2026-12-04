from cryptography.hazmat.primitives.asymmetric import rsa


def legacy_partner_key():
    # y2q:ignore the partner's HSM only takes RSA; tracked in SEC-142
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
