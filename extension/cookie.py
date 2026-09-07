from dataclasses import dataclass

from common import ExtensionType
from reader.struct import TLSExtension, variable


@dataclass
class Cookie(TLSExtension):
    extension_type = ExtensionType.cookie

    cookie: variable[2]
