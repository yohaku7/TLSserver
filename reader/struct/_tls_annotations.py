from dataclasses import dataclass
from typing import Annotated


__all__ = [
    "uint8",
    "uint16",
    "uint24",
    "uint32",
    "fixed",
    "variable",
    "vector",
]

type uint8  = Annotated[int, UInt(1)]
type uint16 = Annotated[int, UInt(2)]
type uint24 = Annotated[int, UInt(3)]
type uint32 = Annotated[int, UInt(4)]


class fixed:
    def __class_getitem__(cls, size: int):
        return Annotated[bytes, Fixed(size)]


class variable:
    def __class_getitem__(cls, header_size: int):
        return Annotated[bytes, Variable(header_size)]


class vector:
    def __class_getitem__(cls, args: tuple[int, type]):
        header_size, element = args
        return Annotated[list, Vector(header_size, element)]


@dataclass(frozen=True)
class UInt:
    size: int


@dataclass(frozen=True)
class Fixed:
    size: int


@dataclass(frozen=True)
class Variable:
    header_size: int


@dataclass(frozen=True)
class Vector:
    header_size: int
    element: type
