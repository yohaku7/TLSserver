from dataclasses import dataclass

from reader.struct import TLSHandshake
from tls.common import HandshakeType

__all__ = ["MessageHash"]


@dataclass
class MessageHash(TLSHandshake):
    handshake_type = HandshakeType.message_hash

    message_hash: bytes
