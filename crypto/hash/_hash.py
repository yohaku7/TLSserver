from abc import ABC, abstractmethod


__all__ = ["Hash", "HashAlgorithm"]

from copy import deepcopy

from typing import ClassVar

type HashAlgorithm = type[Hash]


class Hash(ABC):
    block_size: ClassVar[int]
    digest_size: ClassVar[int]

    def __init__(self, initial_data: bytes | None = None):
        pass

    @abstractmethod
    def update(self, data: bytes):
        pass

    @abstractmethod
    def digest(self) -> bytes:
        pass

    @staticmethod
    def hash(hash_algorithm: type["Hash"], data: bytes) -> bytes:
        h = hash_algorithm()
        h.update(data)
        return h.digest()

    def copy(self) -> "Hash":
        return deepcopy(self)
