from reader.struct import TLSExtension
from tls.common import ExtensionType

__all__ = ["Padding"]


class Padding(TLSExtension):
    extension_type = ExtensionType.padding

    padding: bytes
