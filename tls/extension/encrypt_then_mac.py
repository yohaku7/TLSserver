from reader.struct import TLSExtension
from tls.common import ExtensionType

__all__ = [
    "EncryptThenMAC",
]


class EncryptThenMAC(TLSExtension):
    extension_type = ExtensionType.encrypt_then_mac
