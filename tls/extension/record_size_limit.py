from dataclasses import dataclass

from reader.struct import TLSExtension, uint16
from tls.common import ExtensionType

__all__ = ["RecordSizeLimit"]


@dataclass
class RecordSizeLimit(TLSExtension):
    # refer: RFC8449
    extension_type = ExtensionType.record_size_limit

    record_size_limit: uint16
