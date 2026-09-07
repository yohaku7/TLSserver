from common import ExtensionType
from reader.struct import TLSExtension


class ExtendedMasterSecret(TLSExtension):
    extension_type = ExtensionType.extended_master_secret
