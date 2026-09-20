from dataclasses import dataclass

from reader.struct import TLSExtension, variable
from tls.common import ExtensionType

__all__ = ["RenegotiationInfo"]


@dataclass
class RenegotiationInfo(TLSExtension):
    extension_type = ExtensionType.renegotiation_info

    renegotiated_connection: variable[1]
