from cryptography import x509
from cryptography.hazmat.primitives.serialization import (Encoding,
                                                          load_pem_private_key)

from crypto.ecc import signature
from crypto.ecc.curve import SECP256R1
from crypto.ecc.key import ECPrivateKey

__all__ = ["TLSCertificateManager"]

from crypto.hash import HashAlgorithm


class TLSCertificateManager:
    def __init__(self, private_key_path: str, cert_path: str):
        with open(private_key_path, "rb") as f:
            key = f.read()
            key = load_pem_private_key(key, None)
        self.__private_key = ECPrivateKey(
            key.private_numbers().private_value, SECP256R1
        )
        self.__public_key = self.__private_key.public_key

        with open(cert_path, "rb") as f:
            cert = f.read()
            cert = x509.load_pem_x509_certificate(cert)
        self.__cert = cert.public_bytes(Encoding.DER)

    def sign(self, content: bytes, hash_algorithm: HashAlgorithm) -> bytes:
        return signature.sign(self.__private_key, content, hash_algorithm).encode()

    @property
    def public_key(self):
        return self.__public_key

    @property
    def cert(self) -> bytes:
        return self.__cert
