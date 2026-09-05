from dataclasses import dataclass

from reader import new


@dataclass(frozen=True)
class Padding(new.TLSObject):
    padding: bytes

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            -1,
        ]
