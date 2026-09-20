from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import IntEnum


class ASN1TagClass(IntEnum):
    universal = 0
    application = 1
    context_specific = 2
    private = 3


@dataclass(frozen=True)
class ASN1Tag:
    tag_class: ASN1TagClass
    constructed: bool
    number: int

    def encode(self) -> bytes:
        if 0 <= self.number <= 30:
            return (
                (self.tag_class.value << 6) | (self.constructed << 5) | self.number
            ).to_bytes()
        elif self.number >= 31:
            number = self.number
            leading_octet = (
                (self.tag_class.value << 6) | (self.constructed << 5) | 0b11111
            ).to_bytes()
            encoded = bytearray()
            while number:
                encoded.append((1 << 7) | (number & 0b1111111))
                number >>= 7
            encoded = bytearray(reversed(encoded))
            encoded[-1] &= 0b01111111
            subsequent_octets = bytes(encoded)
            return leading_octet + subsequent_octets
        raise ValueError("invalid tag number")


class ASN1Object(ABC):
    @property
    @abstractmethod
    def tag(self) -> ASN1Tag:
        pass

    @abstractmethod
    def _encode_content(self) -> bytes:
        pass

    def encode(self) -> bytes:
        tag = self.tag.encode()
        content = self._encode_content()
        length = len(content)
        length = (
            length.to_bytes((length.bit_length() + 7) // 8) if length > 0 else b"\x00"
        )
        return tag + length + content


class EndOfContents(ASN1Object):
    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 0)

    def _encode_content(self) -> bytes:
        return b""


@dataclass(frozen=True)
class Boolean(ASN1Object):
    value: bool

    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 1)

    def _encode_content(self) -> bytes:
        return b"\xff" if self.value else b"\x00"


@dataclass(frozen=True)
class Integer(ASN1Object):
    value: int

    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 2)

    def _encode_content(self) -> bytes:
        if self.value >= 0:
            length = (self.value.bit_length() + 7) // 8
            if self.value.bit_length() % 8 == 0:
                length += 1
        else:
            length = ((~self.value).bit_length() + 1 + 7) // 8
        return self.value.to_bytes(length, "big", signed=True)


@dataclass(frozen=True)
class BitString(ASN1Object):
    value: bytes

    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 3)

    def _encode_content(self) -> bytes:
        if len(self.value) < 1:
            return b"\x00"
        unused_bits = 0
        while (self.value[-1] >> unused_bits) & 1 == 0:
            unused_bits += 1
        leading_octet = unused_bits.to_bytes()
        return leading_octet + self.value


@dataclass(frozen=True)
class OctetString(ASN1Object):
    value: bytes

    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 4)

    def _encode_content(self) -> bytes:
        return self.value


class Null(ASN1Object):
    @property
    def tag(self) -> ASN1Tag:
        return ASN1Tag(ASN1TagClass.universal, False, 5)

    def _encode_content(self) -> bytes:
        return b""


def main():
    tag = ASN1Tag(ASN1TagClass.context_specific, True, 31415926535)
    print(tag.encode().hex(" "))
    integer = Integer(11111111111111111111111111111)
    print(integer.encode().hex(" "))
    bit = BitString(bytes.fromhex("0A 3B 5F 29 1C D0"))
    print(bit.encode().hex(" "))
    octet = OctetString(b"Hello ASN.1")
    print(octet.encode().hex(" "))
    null = Null()
    print(null.encode().hex(" "))


if __name__ == "__main__":
    main()
