# refer: NIST SP 800-224 (Initial Public Draft) (https://doi.org/10.6028/NIST.SP.800-224.ipd)
from copy import deepcopy

from crypto.hash import Hash


__all__ = ["HMAC"]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class HMAC:
    def __init__(
        self, __hash: type[Hash], key: bytes, initial_msg: bytes | None = None
    ):
        self.__hash_algo = __hash
        self.__hash = __hash()
        self.__l = self.__hash.digest_size
        self.__b = self.__hash.block_size
        self.__ipad = b"\x36" * self.__b
        self.__opad = b"\x5c" * self.__b

        if len(key) == self.__b:
            self.__k0 = key
        elif len(key) > self.__b:
            self.__k0 = Hash.hash(__hash, key) + b"\x00" * (self.__b - self.__l)
        else:
            self.__k0 = key + b"\x00" * (self.__b - len(key))

        self.__hash.update(xor_bytes(self.__k0, self.__ipad))
        if initial_msg is not None:
            self.__hash.update(initial_msg)

    def update(self, msg: bytes):
        self.__hash.update(msg)

    def digest(self) -> bytes:
        content = xor_bytes(self.__k0, self.__opad) + self.__hash.digest()
        return Hash.hash(self.__hash_algo, content)

    def copy(self) -> "HMAC":
        return deepcopy(self)
