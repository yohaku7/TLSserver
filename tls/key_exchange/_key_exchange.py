from abc import ABC, abstractmethod

from crypto.ecc.curve import CURVE25519, SECP256R1, SECP384R1, SECP521R1
from crypto.ecc.ecdh import ecdh
from crypto.ecc.encoding import decode_point, encode_point
from crypto.ecc.key_pair import (ECCKeyPair,
                                 generate_key_pair_using_extra_random_bits)
from crypto.ecc.validation import ecc_full_public_key_validation
from crypto.ecc.x25519 import X25519PrivateKey, X25519PublicKey, X25519Util
from tls.common import AlertDescription, NamedGroup, TLSAlertException

__all__ = [
    "create_key_exchange",
]


def create_key_exchange(named_group: NamedGroup) -> "TLSKeyExchange":
    match named_group:
        case NamedGroup.secp256r1:
            key_exchange = TLSSecp256r1KeyExchange()
        case NamedGroup.secp384r1:
            key_exchange = TLSSecp384r1KeyExchange()
        case NamedGroup.secp521r1:
            key_exchange = TLSSecp521r1KeyExchange()
        case NamedGroup.x25519:
            key_exchange = TLSX25519KeyExchange()
        case _:
            raise ValueError("unsupported named group")
    return key_exchange


class TLSKeyExchange(ABC):
    @property
    @abstractmethod
    def group(self) -> NamedGroup:
        pass

    @property
    @abstractmethod
    def key_exchange(self) -> bytes:
        """KeyShare Extension の key_exchange 値。"""
        pass

    @abstractmethod
    def exchange(self, peer_public_key: bytes) -> bytes:
        pass


class TLSSecp256r1KeyExchange(TLSKeyExchange):
    def __init__(self, key_pair: ECCKeyPair | None = None):
        if not key_pair:
            key_pair = generate_key_pair_using_extra_random_bits(SECP256R1)
        self.__key_pair = key_pair

    @property
    def group(self) -> NamedGroup:
        return NamedGroup.secp256r1

    @property
    def key_exchange(self) -> bytes:
        return encode_point(
            self.__key_pair.public_key.point, self.__key_pair.public_key.curve
        )

    def exchange(self, peer_public_key: bytes) -> bytes:
        point = decode_point(peer_public_key, SECP256R1)
        public_key = ecc_full_public_key_validation(point, SECP256R1)
        if not public_key:
            raise TLSAlertException(AlertDescription.illegal_parameter)
        return ecdh(self.__key_pair.private_key, public_key)


class TLSSecp384r1KeyExchange(TLSKeyExchange):
    def __init__(self, key_pair: ECCKeyPair | None = None):
        if not key_pair:
            key_pair = generate_key_pair_using_extra_random_bits(SECP384R1)
        self.__key_pair = key_pair

    @property
    def group(self) -> NamedGroup:
        return NamedGroup.secp384r1

    @property
    def key_exchange(self) -> bytes:
        return encode_point(
            self.__key_pair.public_key.point, self.__key_pair.public_key.curve
        )

    def exchange(self, peer_public_key: bytes) -> bytes:
        point = decode_point(peer_public_key, SECP384R1)
        public_key = ecc_full_public_key_validation(point, SECP384R1)
        if not public_key:
            raise TLSAlertException(AlertDescription.illegal_parameter)
        return ecdh(self.__key_pair.private_key, public_key)


class TLSSecp521r1KeyExchange(TLSKeyExchange):
    def __init__(self, key_pair: ECCKeyPair | None = None):
        if not key_pair:
            key_pair = generate_key_pair_using_extra_random_bits(SECP521R1)
        self.__key_pair = key_pair

    @property
    def group(self) -> NamedGroup:
        return NamedGroup.secp521r1

    @property
    def key_exchange(self) -> bytes:
        return encode_point(
            self.__key_pair.public_key.point, self.__key_pair.public_key.curve
        )

    def exchange(self, peer_public_key: bytes) -> bytes:
        point = decode_point(peer_public_key, SECP521R1)
        public_key = ecc_full_public_key_validation(point, SECP521R1)
        if not public_key:
            raise TLSAlertException(AlertDescription.illegal_parameter)
        return ecdh(self.__key_pair.private_key, public_key)


class TLSX25519KeyExchange(TLSKeyExchange):
    def __init__(self, private_key: X25519PrivateKey | None = None):
        if not private_key:
            private_key = X25519PrivateKey.generate()
        self.__private_key = private_key

    @property
    def group(self) -> NamedGroup:
        return NamedGroup.x25519

    @property
    def key_exchange(self) -> bytes:
        return self.__private_key.public_key.encode()

    def exchange(self, peer_public_key: bytes) -> bytes:
        public_key = X25519PublicKey.from_bytes(peer_public_key)
        shared = CURVE25519.mul_montgomery_ladder(
            public_key.xCoordinate, self.__private_key.scalar
        )
        shared_secret = X25519Util.encode_xCoordinate(shared)

        # refer: RFC9846 §7.4.2
        # For these curves, implementations SHOULD use the approach specified in [RFC7748] to calculate
        # the Diffie-Hellman shared secret. Implementations MUST check whether the computed Diffie-Hellman
        # shared secret is the all-zero value and abort if so, as described in Section 6 of [RFC7748].
        if not any(shared_secret):
            raise TLSAlertException(AlertDescription.illegal_parameter)
        return shared_secret
