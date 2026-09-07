from dataclasses import dataclass

from common import HandshakeType, ExtensionType
from reader import BytesReader
from reader.struct import TLSExtension, uint32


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


@dataclass(frozen=True)
class EarlyData:
    @classmethod
    def parse(cls, br: BytesReader, **additional_data):
        h_type = additional_data["handshake_type"]
        if h_type == HandshakeType.client_hello:
            return EarlyDataIndicationClientHello.parse(br)
        elif h_type == HandshakeType.encrypted_extensions:
            return EarlyDataIndicationEncryptedExtensions.parse(br)
        elif h_type == HandshakeType.new_session_ticket:
            return EarlyDataIndicationNewSessionTicket.parse(br)
