from dataclasses import dataclass

__all__ = ["RecordSizeLimit"]

from common import ExtensionType
from reader.struct import TLSExtension, uint16


@dataclass
class RecordSizeLimit(TLSExtension):
    extension_type = ExtensionType.record_size_limit

    limit: uint16
