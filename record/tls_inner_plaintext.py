from dataclasses import dataclass

from common import ContentType
from reader import BytesReader


@dataclass(frozen=True)
class TLSInnerPlaintext:
    content: bytes
    type: ContentType
    zeros: bytes  # zero-padding.

    @staticmethod
    def from_bytes(data: bytes):
        # バイナリの末尾から処理
        data_rev = bytes(reversed(data))
        br = BytesReader(data_rev)
        zeros = b""
        while br.remaining_bytes[0] == b"\x00":  # パディングを取り除く
            zeros += br.fixed(1)
        content_type = ContentType(br.uint8())
        content = bytes(reversed(br.remaining_bytes))
        return TLSInnerPlaintext(content, content_type, zeros)

    def unparse(self):
        return self.content + self.type.to_bytes(1) + self.zeros
