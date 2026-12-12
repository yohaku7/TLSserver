from dataclasses import dataclass

from tls.common import (CipherSuite, NamedGroup, ProtocolVersion,
                        SignatureScheme)
from tls.common.psk_key_exchange_mode import PskKeyExchangeMode
from tls.extension import Cookie, KeyShareClientHello, PreSharedKeyClientHello

__all__ = ["TLSClientHelloInfo"]


@dataclass
class TLSClientHelloInfo:
    random: bytes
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
