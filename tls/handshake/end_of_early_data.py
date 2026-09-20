from dataclasses import dataclass

__all__ = ["EndOfEarlyData"]

from reader.struct import TLSHandshake
from tls.common import HandshakeType


@dataclass
class EndOfEarlyData(TLSHandshake):
    handshake_type = HandshakeType.end_of_early_data
