from dataclasses import dataclass

__all__ = ["EndOfEarlyData"]

from reader.struct import TLSObject


@dataclass
class EndOfEarlyData(TLSObject):
    pass
