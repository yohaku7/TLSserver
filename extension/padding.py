from common import ExtensionType
from reader.struct import TLSExtension


class Padding(TLSExtension):
    extension_type = ExtensionType.padding

    padding: bytes
