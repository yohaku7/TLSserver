from dataclasses import dataclass

from common import NamedGroup
from reader import new, BytesReader


@dataclass(frozen=True)
class SupportedGroups(new.TLSObject):
    named_group_list: list[int]

    @classmethod
    def from_bytes(cls, data: bytes, **additional_data):
        br = BytesReader(data)
        return SupportedGroups(
            named_group_list=br.read_variable_length_per(2, 2, "int"),
        )

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            (2, True, 2)
        ]
