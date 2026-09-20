from dataclasses import dataclass

from reader.struct import TLSExtension, uint32
from tls.common import ExtensionType, HandshakeType

__all__ = [
    "EarlyDataIndicationClientHello",
    "EarlyDataIndicationEncryptedExtensions",
    "EarlyDataIndicationNewSessionTicket",
]


@dataclass
class EarlyDataIndicationClientHello(TLSExtension):
    extension_type = ExtensionType.early_data
    handshake_context = HandshakeType.client_hello


@dataclass
class EarlyDataIndicationEncryptedExtensions(TLSExtension):
    extension_type = ExtensionType.early_data
    handshake_context = HandshakeType.encrypted_extensions


@dataclass
class EarlyDataIndicationNewSessionTicket(TLSExtension):
    extension_type = ExtensionType.early_data
    handshake_context = HandshakeType.new_session_ticket

    max_early_data_size: uint32
