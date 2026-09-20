from dataclasses import dataclass

from reader.struct import TLSExtension, variable
from tls.common import ExtensionType

__all__ = ["Cookie"]


@dataclass
class Cookie(TLSExtension):
    extension_type = ExtensionType.cookie

    cookie: variable[2]
