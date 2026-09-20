from dataclasses import dataclass

from reader.struct import TLSExtension, vector
from tls.common import ExtensionType
from tls.common.psk_key_exchange_mode import PskKeyExchangeMode

__all__ = ["PskKeyExchangeModes"]


# Reference: RFC8446 §4.2.9


@dataclass
class PskKeyExchangeModes(TLSExtension):
    extension_type = ExtensionType.psk_key_exchange_modes

    ke_modes: vector[1, PskKeyExchangeMode]
