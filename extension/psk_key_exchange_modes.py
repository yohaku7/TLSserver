from dataclasses import dataclass

from common import ExtensionType
from reader.struct import TLSExtension, vector, TLSIntEnum


# Reference: RFC8446 §4.2.9


class PskKeyExchangeMode(TLSIntEnum):
    byte_length = 1

    psk_ke = 0
    psk_dhe_ke = 1


@dataclass
class PskKeyExchangeModes(TLSExtension):
    extension_type = ExtensionType.psk_key_exchange_modes

    ke_modes: vector[1, PskKeyExchangeMode]
