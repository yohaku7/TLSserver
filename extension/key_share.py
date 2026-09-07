from dataclasses import dataclass

from common import HandshakeType, ExtensionType

__all__ = [
    "KeyShareServerHello", "KeyShareHelloRetryRequest", "KeyShareClientHello",
    "KeyShareEntry"
]

from reader.struct import TLSExtension, uint16, variable, TLSObject, vector


@dataclass
class KeyShareEntry(TLSObject):
    group: uint16
    key_exchange: variable[2]


@dataclass
class KeyShareClientHello(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.client_hello

    client_shares: vector[2, KeyShareEntry]


@dataclass
class KeyShareHelloRetryRequest(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.hello_retry_request

    selected_group: uint16


@dataclass
class KeyShareServerHello(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.server_hello

    server_share: KeyShareEntry

    @classmethod
    def _get_lengths(cls) -> list[int | tuple | None]:
        return [
            None
        ]
