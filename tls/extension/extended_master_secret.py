from reader.struct import TLSExtension
from tls.common import ExtensionType

__all__ = [
    "ExtendedMasterSecret",
]


class ExtendedMasterSecret(TLSExtension):
    extension_type = ExtensionType.extended_master_secret
