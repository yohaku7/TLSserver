from dataclasses import dataclass

from common import ContentType
from reader.struct import TLSObject, uint16


@dataclass
class TLSCiphertext(TLSObject):
    opaque_type: ContentType
    legacy_record_version: uint16
    length: uint16
    encrypted_record: bytes
