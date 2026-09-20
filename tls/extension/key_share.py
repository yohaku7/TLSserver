from dataclasses import dataclass

from tls.common import ExtensionType, HandshakeType, NamedGroup

__all__ = [
    "KeyShareServerHello",
    "KeyShareHelloRetryRequest",
    "KeyShareClientHello",
    "KeyShareEntry",
]

from reader.struct import TLSExtension, TLSObject, variable, vector


@dataclass
class KeyShareEntry(TLSObject):
    group: NamedGroup
    key_exchange: variable[2]


@dataclass
class KeyShareClientHello(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.client_hello

    client_shares: vector[2, KeyShareEntry]


@dataclass
class KeyShareHelloRetryRequest(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.server_hello

    selected_group: NamedGroup


@dataclass
class KeyShareServerHello(TLSExtension):
    extension_type = ExtensionType.key_share
    handshake_context = HandshakeType.server_hello

    server_share: KeyShareEntry
