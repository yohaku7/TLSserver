# -*- coding: UTF-8 -*-
from dataclasses import dataclass

from reader import new


@dataclass(frozen=True)
class ServerName(new.TLSObject):
    name_type: int
    name: bytes

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            1,
            (2, True),
        ]


@dataclass(frozen=True)
class ServerNameList(new.TLSObject):
    server_name_list: list[ServerName]

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            (2, True),
        ]
