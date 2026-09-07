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
        return self.__data[self.__pos:]

    def uint8(self) -> int:
        return self.read_uint(1)

    def uint16(self) -> int:
        return self.read_uint(2)

    def uint24(self) -> int:
        return self.read_uint(3)

    def uint32(self) -> int:
        return self.read_uint(4)

    def uint8_vec(self, header_size: int) -> list[int]:
        return [
            int.from_bytes(x, "big")
            for x in self.vector_elements(header_size, 1)
        ]

    def uint16_vec(self, header_size: int) -> list[int]:
        return [
            int.from_bytes(x, "big")
            for x in self.vector_elements(header_size, 2)
        ]

    def uint24_vec(self, header_size: int) -> list[int]:
        return [
            int.from_bytes(x, "big")
            for x in self.vector_elements(header_size, 3)
        ]

    def uint32_vec(self, header_size: int) -> list[int]:
        return [
            int.from_bytes(x, "big")
            for x in self.vector_elements(header_size, 4)
        ]

    def fixed(self, length: int) -> bytes:
        return self._read(length)

    def vector(self, header_size: int) -> bytes:
        length = self.read_uint(header_size)
        return self._read(length)

    def vector_elements(
        self,
        header_size: int,
        element_size: int,
    ) -> list[bytes]:
        data = self.vector(header_size)

        if len(data) % element_size != 0:
            raise ValueError(
                f"vector length {len(data)} is not divisible "
                f"by element size {element_size}"
            )

        return [
            data[i:i + element_size]
            for i in range(0, len(data), element_size)
        ]

    def _require_bytes(self, length: int):
        if length < 0:
            raise ValueError("length must not be negative")
        if self.remaining_length < length:
            raise EOFError("unexpected eof of input")

    def _read(self, length: int) -> bytes:
        self._require_bytes(length)
        start = self.__pos
        self.__pos += length
        return self.__data[start:self.__pos]

    def read_uint(self, length: int):
        return int.from_bytes(self._read(length), "big")
