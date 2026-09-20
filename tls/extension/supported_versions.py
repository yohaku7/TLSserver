from dataclasses import dataclass

from reader.struct import TLSExtension, vector
from tls.common import ExtensionType, HandshakeType, ProtocolVersion

__all__ = ["SupportedVersionsClientHello", "SupportedVersionsServerHello"]


@dataclass
class SupportedVersionsClientHello(TLSExtension):
    extension_type = ExtensionType.supported_versions
    handshake_context = HandshakeType.client_hello

    version: vector[1, ProtocolVersion]


@dataclass
class SupportedVersionsServerHello(TLSExtension):
    extension_type = ExtensionType.supported_versions
    handshake_context = HandshakeType.server_hello

    version: ProtocolVersion
