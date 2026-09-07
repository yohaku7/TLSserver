from common import ExtensionType
from reader.struct import TLSExtension


class EncryptThenMAC(TLSExtension):
    extension_type = ExtensionType.encrypt_then_mac
