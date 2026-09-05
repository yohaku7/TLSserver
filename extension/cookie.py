from dataclasses import dataclass

from reader import new


@dataclass(frozen=True)
class Cookie(new.TLSObject):
    cookie: bytes

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            (2, True),
        ]
