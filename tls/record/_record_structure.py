from dataclasses import dataclass

__all__ = ["TLSRecordHeader", "TLSRecord", "TLSCiphertext", "TLSInnerPlaintext"]


from reader import BytesReader
from reader.struct import TLSObject, uint16
from tls.common import ContentType


@dataclass(frozen=True)
class TLSRecord:
    content_type: int
    fragment: bytes


@dataclass(frozen=True)
class TLSRecordHeader:
    content_type: int
    legacy_record_version: int
    length: int

    @classmethod
    def from_bytes(cls, data: bytes):
        return TLSRecordHeader(
            content_type=int.from_bytes(data[0:1], byteorder="big"),
            legacy_record_version=int.from_bytes(data[1:3], byteorder="big"),
            length=int.from_bytes(data[3:5], byteorder="big"),
        )

    def to_bytes(self) -> bytes:
        return (
            int.to_bytes(self.content_type, 1)
            + int.to_bytes(self.legacy_record_version, 2)
            + int.to_bytes(self.length, 2)
        )


@dataclass
class TLSCiphertext(TLSObject):
    opaque_type: ContentType
    legacy_record_version: uint16
    length: uint16
    encrypted_record: bytes


@dataclass(frozen=True)
class TLSInnerPlaintext:
    content: bytes
    type: ContentType
    zeros: bytes  # zero-padding

    @staticmethod
    def from_bytes(data: bytes):
        # バイナリの末尾から処理
        data_rev = bytes(reversed(data))
        br = BytesReader(data_rev)
        zeros = b""
        while br.remaining_bytes[0] == 0:  # パディングを取り除く
            zeros += br.fixed(1)
        content_type = ContentType(br.uint8())
        content = bytes(reversed(br.remaining_bytes))
        return TLSInnerPlaintext(content, content_type, zeros)

    def unparse(self):
        return self.content + self.type.to_bytes(1) + self.zeros
