from dataclasses import dataclass

from common import NamedGroup, SignatureScheme, ProtocolVersion
from extension.cookie import Cookie
from extension.key_share import KeyShareClientHello
from extension.pre_shared_key import PreSharedKeyClientHello
from extension.psk_key_exchange_modes import PskKeyExchangeMode
from handshake import CipherSuite


@dataclass
class TLSClientHelloInfo:
    legacy_session_id: bytes
    cipher_suites: list[CipherSuite | int]
    supported_versions: list[ProtocolVersion | int] | None = None
    key_share: KeyShareClientHello | None = None
    pre_shared_key: PreSharedKeyClientHello | None = None
    psk_key_exchange_modes: list[PskKeyExchangeMode | int] | None = None
    supported_groups: list[NamedGroup | int] | None = None
    signature_algorithms: list[SignatureScheme | int] | None = None
    early_data_exist: bool = False
    cookie: Cookie | None = None
