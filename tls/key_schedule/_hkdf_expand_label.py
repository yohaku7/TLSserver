from dataclasses import dataclass

from crypto.hash import HashAlgorithm
from crypto.hkdf import HKDF
from reader.struct import TLSObject, uint16, variable

__all__ = ["hkdf_expand_label"]


@dataclass
class HkdfLabel(TLSObject):
    length: uint16
    label: variable[1]
    context: variable[1]


def hkdf_expand_label(
    hash_algorithm: HashAlgorithm,
    secret: bytes,
    label: bytes,
    context: bytes,
    length: int,
):
    # refer: RFC8446 §7.1
    hkdf_label = HkdfLabel(length, b"tls13 " + label, context).to_bytes()
    return HKDF.expand(secret, hkdf_label, length, hash_algorithm)


def main():
    from crypto.hash import SHA256

    # お借りしました:
    # https://github.com/elliptic-shiho/tls13/blob/816fb6ee584965806ecbb9ecab249fd45e07c702/src/tls/crypto/cipher_suite.rs#L204-L219
    initial_secret = bytes.fromhex(
        "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
    )
    client_initial_secret = bytes.fromhex(
        "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    )
    actual = hkdf_expand_label(SHA256, initial_secret, b"client in", b"", 32)
    assert actual == client_initial_secret


if __name__ == "__main__":
    main()
