# refer: RFC 8017 (https://www.rfc-editor.org/info/rfc8017/)
from crypto.rsa.key import RSAPrivateKey, RSAPublicKey


def rsa_encryption_primitive(public_key: RSAPublicKey, message: int) -> int:
    if not 0 <= message <= public_key.modulus - 1:
        raise ValueError("message representative out of range")
    c = pow(message, public_key.exponent, public_key.modulus)
    return c


def rsa_decryption_primitive(private_key: RSAPrivateKey, ciphertext: int) -> int:
    if not 0 <= ciphertext <= private_key.modulus - 1:
        raise ValueError("ciphertext representative out of range")
    m = pow(ciphertext, private_key.d, private_key.modulus)
    return m


def rsa_signature_primitive(private_key: RSAPrivateKey, message: int) -> int:
    if not 0 <= message <= private_key.modulus - 1:
        raise ValueError("message representative out of range")
    s = pow(message, private_key.d, private_key.modulus)
    return s


def rsa_verification_primitive(public_key: RSAPublicKey, signature: int) -> int:
    if not 0 <= signature <= public_key.modulus - 1:
        raise ValueError("signature representative out of range")
    m = pow(signature, public_key.exponent, public_key.modulus)
    return m
