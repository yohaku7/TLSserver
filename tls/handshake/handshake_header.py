from dataclasses import dataclass

from reader.struct import TLSObject, uint24
from tls.common import HandshakeType

__all__ = ["TLSHandshakeHeader"]


@dataclass
class TLSHandshakeHeader(TLSObject):
    handshake_type: HandshakeType
    length: uint24
