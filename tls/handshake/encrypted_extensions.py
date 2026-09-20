from dataclasses import dataclass

from reader.struct import TLSHandshake, variable
from tls.common import HandshakeType

__all__ = ["EncryptedExtensions"]


@dataclass
class EncryptedExtensions(TLSHandshake):
    handshake_type = HandshakeType.encrypted_extensions

    extensions: variable[2]
