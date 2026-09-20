# -*- coding: UTF-8 -*-


__all__ = [
    "BytesReader",
]


class BytesReader:
    """バイト列を加工したり、数値を読み取ったりするクラス。"""

    def __init__(self, data: bytes):
        self.__data = data
        self.__length = len(self.__data)
        self.__pos = 0

    @property
    def remaining_length(self) -> int:
        return len(self.__data) - self.__pos

    @property
    def remaining_bytes(self) -> bytes:
        return self.__data[self.__pos :]

    def uint8(self) -> int:
        return self.read_uint(1)

    def uint16(self) -> int:
        return self.read_uint(2)

    def uint24(self) -> int:
        return self.read_uint(3)

    def uint32(self) -> int:
        return self.read_uint(4)

    def fixed(self, length: int) -> bytes:
        return self._read(length)

    def variable(self, header_size: int) -> bytes:
        length = self.read_uint(header_size)
        return self._read(length)

    def _require_bytes(self, length: int):
        if length < 0:
            raise ValueError("length must not be negative")
        if self.remaining_length < length:
            raise EOFError("unexpected eof of input")

    def _read(self, length: int) -> bytes:
        self._require_bytes(length)
        start = self.__pos
        self.__pos += length
        return self.__data[start : self.__pos]

    def read_uint(self, length: int):
        return int.from_bytes(self._read(length), "big")
