from dataclasses import dataclass

from common import ExtensionType
from reader.struct import variable, TLSExtension


@dataclass
class RenegotiationInfo(TLSExtension):
    extension_type = ExtensionType.renegotiation_info

    renegotiated_connection: variable[1]
