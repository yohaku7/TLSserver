from abc import ABC, abstractmethod

from cryptography.hazmat.primitives.hashes import HashAlgorithm

from crypto.rsa.pkcs1_signature import rsa_ssa_pss_sign
from tls.common import SignatureScheme


class TLSSignature(ABC):
    @property
    @abstractmethod
    def signature_algorithm(self) -> SignatureScheme:
        pass

    @abstractmethod
    def sign(self, message: bytes) -> bytes:
        pass

    @abstractmethod
    def verify(self, message: bytes) -> bool:
        pass


class RSAPSSSignature(TLSSignature):
    def __init__(
        self, signature_algorithm: SignatureScheme, hash_algorithm: HashAlgorithm
    ):
        self.__signature_algorithm = signature_algorithm
        self.__hash_algo = hash_algorithm

    @property
    def signature_algorithm(self) -> SignatureScheme:
        return self.__signature_algorithm

    def sign(self, message: bytes) -> bytes:
        rsa_ssa_pss_sign()
