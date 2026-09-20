from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes

from reader import TLSIntEnum

__all__ = ["CipherSuite", "CipherSuiteInfo"]


class CipherSuite(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 2

    TLS_AES_128_GCM_SHA256 = 0x1301
    TLS_AES_256_GCM_SHA384 = 0x1302
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303
    TLS_AES_128_CCM_SHA256 = 0x1304
    TLS_AES_128_CCM_8_SHA256 = 0x1305

    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C


@dataclass
class CipherSuiteInfo:
    cipher_suite: CipherSuite
    hash_algorithm: hashes.HashAlgorithm
