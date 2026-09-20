from dataclasses import dataclass
from typing import ClassVar

__all__ = ["ECPoint", "InfinityPoint", "Point"]


type Point = ECPoint | InfinityPoint


class InfinityPoint:
    pass


@dataclass(frozen=True)
class ECPoint:
    INFINITY: ClassVar[InfinityPoint] = InfinityPoint()

    x: int
    y: int
