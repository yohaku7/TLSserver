from abc import ABCMeta, abstractmethod
from enum import EnumMeta, IntEnum
from typing import Any, Literal, Self, SupportsIndex


class _TLSIntEnumMeta(EnumMeta, ABCMeta):
    def __contains__(self: type[IntEnum], value: object) -> bool:
        if isinstance(value, int):
            value = self(value)
        return isinstance(value, self) and value.value in self._value2member_map_


class TLSIntEnum(IntEnum, metaclass=_TLSIntEnumMeta):
    @classmethod
    @abstractmethod
    def byte_length(cls) -> int:
        pass

    @classmethod
    def _missing_(cls, value: object) -> Any:
        if isinstance(value, int):
            pseudo_member = int.__new__(cls, value)
            pseudo_member._value_ = value
            pseudo_member._name_ = f"UNKNOWN({value})"
            return pseudo_member
        return None

    @classmethod
    def from_bytes(
        cls,
        bytes,
        byteorder: Literal["little", "big"] = "big",
        *,
        signed: bool = False,
    ) -> Self:
        value = int.from_bytes(bytes, byteorder, signed=signed)
        return cls(value)

    def to_bytes(
        self,
        length: SupportsIndex | None = None,
        byteorder: Literal["little", "big"] = "big",
        *,
        signed: bool = False,
    ) -> bytes:
        if not length:
            length = self.byte_length()
        elif length != self.byte_length():
            raise ValueError(
                f"length is not equal to byte_length ({self.byte_length()})"
            )
        return super().to_bytes(length, byteorder, signed=signed)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}.{self.name}: {self.value}>"

    def __str__(self) -> str:
        return f"{self.__class__.__name__}.{self.name}"
