# refer: NIST FIPS 180-4 (https://doi.org/10.6028/NIST.FIPS.180-4)
from dataclasses import dataclass


def rotl(x: bytes, n: int, w: int) -> bytes:
    assert 0 <= n < w
    return (
        (int.from_bytes(x, "big") << n) | (int.from_bytes(x, "big") >> (w - n))
    ).to_bytes(w, "big")


def rotr(x: bytes, n: int, w: int) -> bytes:
    assert 0 <= n < w
    return (
        (int.from_bytes(x, "big") >> n) | (int.from_bytes(x, "big") << (w - n))
    ).to_bytes(w, "big")


def shr(x: bytes, n: int, w: int) -> bytes:
    assert 0 <= n < w
    return (int.from_bytes(x, "big") >> n).to_bytes(w, "big")


class Word:
    def __init__(self, bit_length: int, data: bytes):
        self.__w = bit_length
        self.__byte_len = (self.__w + 7) // 8
        self.data = data

    def __and__(self, other: "Word"):
        return Word(self.__w, bytes([x & y for x, y in zip(self.data, other.data)]))

    def __or__(self, other: "Word"):
        return Word(self.__w, bytes([x | y for x, y in zip(self.data, other.data)]))

    def __xor__(self, other: "Word"):
        return Word(self.__w, bytes([x ^ y for x, y in zip(self.data, other.data)]))

    def __invert__(self):
        return Word(self.__w, bytes([~x & ((1 << 8) - 1) for x in self.data]))

    def __add__(self, other: "Word"):
        x = int.from_bytes(self.data)
        y = int.from_bytes(other.data)
        z = (x + y) & ((1 << self.__w) - 1)
        return Word(self.__w, z.to_bytes(self.__byte_len, "big"))

    def __repr__(self) -> str:
        return f"Word({self.__w}bit, {self.data.hex()})"

    def SHR(self, n: int):
        assert 0 <= n < self.__w
        return Word(
            self.__w,
            (int.from_bytes(self.data, "big") >> n).to_bytes(self.__byte_len, "big"),
        )

    def ROTL(self, n: int):
        assert 0 <= n < self.__w
        return Word(
            self.__w,
            (
                (int.from_bytes(self.data, "big") << n)
                | (int.from_bytes(self.data, "big") >> (self.__w - n))
                & ((1 << self.__w) - 1)
            ).to_bytes(self.__byte_len, "big"),
        )

    def ROTR(self, n: int):
        assert 0 <= n < self.__w
        return Word(
            self.__w,
            (
                (int.from_bytes(self.data, "big") >> n)
                | (int.from_bytes(self.data, "big") << (self.__w - n))
                & ((1 << self.__w) - 1)
            ).to_bytes(self.__byte_len, "big"),
        )


@dataclass
class HashValue:
    a: Word
    b: Word
    c: Word
    d: Word
    e: Word
    f: Word
    g: Word
    h: Word

    def __repr__(self) -> str:
        return f"HashValue({' '.join([x.data.hex() for x in [self.a, self.b, self.c, self.d, self.e, self.f, self.g, self.h]])})"


class WordAlgorithm32Bit:
    @staticmethod
    def Ch(x: Word, y: Word, z: Word) -> Word:
        return (x & y) ^ (~x & z)

    @staticmethod
    def Maj(x: Word, y: Word, z: Word) -> Word:
        return (x & y) ^ (x & z) ^ (y & z)

    @staticmethod
    def SIGMA_0(x: Word) -> Word:
        return x.ROTR(2) ^ x.ROTR(13) ^ x.ROTR(22)

    @staticmethod
    def SIGMA_1(x: Word) -> Word:
        return x.ROTR(6) ^ x.ROTR(11) ^ x.ROTR(25)

    @staticmethod
    def sigma_0(x: Word) -> Word:
        return x.ROTR(7) ^ x.ROTR(18) ^ x.SHR(3)

    @staticmethod
    def sigma_1(x: Word) -> Word:
        return x.ROTR(17) ^ x.ROTR(19) ^ x.SHR(10)

    __K: list[int] = [
        0x428A2F98,
        0x71374491,
        0xB5C0FBCF,
        0xE9B5DBA5,
        0x3956C25B,
        0x59F111F1,
        0x923F82A4,
        0xAB1C5ED5,
        0xD807AA98,
        0x12835B01,
        0x243185BE,
        0x550C7DC3,
        0x72BE5D74,
        0x80DEB1FE,
        0x9BDC06A7,
        0xC19BF174,
        0xE49B69C1,
        0xEFBE4786,
        0x0FC19DC6,
        0x240CA1CC,
        0x2DE92C6F,
        0x4A7484AA,
        0x5CB0A9DC,
        0x76F988DA,
        0x983E5152,
        0xA831C66D,
        0xB00327C8,
        0xBF597FC7,
        0xC6E00BF3,
        0xD5A79147,
        0x06CA6351,
        0x14292967,
        0x27B70A85,
        0x2E1B2138,
        0x4D2C6DFC,
        0x53380D13,
        0x650A7354,
        0x766A0ABB,
        0x81C2C92E,
        0x92722C85,
        0xA2BFE8A1,
        0xA81A664B,
        0xC24B8B70,
        0xC76C51A3,
        0xD192E819,
        0xD6990624,
        0xF40E3585,
        0x106AA070,
        0x19A4C116,
        0x1E376C08,
        0x2748774C,
        0x34B0BCB5,
        0x391C0CB3,
        0x4ED8AA4A,
        0x5B9CCA4F,
        0x682E6FF3,
        0x748F82EE,
        0x78A5636F,
        0x84C87814,
        0x8CC70208,
        0x90BEFFFA,
        0xA4506CEB,
        0xBEF9A3F7,
        0xC67178F2,
    ]
    K: list[Word] = [Word(32, k.to_bytes(4, "big")) for k in __K]

    @staticmethod
    def parse_message(padded_message: bytes) -> list[list[Word]]:
        assert len(padded_message) % 64 == 0
        result = []
        blocks = [padded_message[i : i + 64] for i in range(0, len(padded_message), 64)]
        for block in blocks:
            result.append([Word(32, block[i : i + 4]) for i in range(0, 64, 4)])
        return result


class WordAlgorithm64Bit:
    @staticmethod
    def Ch(x: Word, y: Word, z: Word) -> Word:
        return (x & y) ^ (~x & z)

    @staticmethod
    def Maj(x: Word, y: Word, z: Word) -> Word:
        return (x & y) ^ (x & z) ^ (y & z)

    @staticmethod
    def SIGMA_0(x: Word) -> Word:
        return x.ROTR(28) ^ x.ROTR(34) ^ x.ROTR(39)

    @staticmethod
    def SIGMA_1(x: Word) -> Word:
        return x.ROTR(14) ^ x.ROTR(18) ^ x.ROTR(41)

    @staticmethod
    def sigma_0(x: Word) -> Word:
        return x.ROTR(1) ^ x.ROTR(8) ^ x.SHR(7)

    @staticmethod
    def sigma_1(x: Word) -> Word:
        return x.ROTR(19) ^ x.ROTR(61) ^ x.SHR(6)

    __K: list[int] = [
        0x428A2F98D728AE22,
        0x7137449123EF65CD,
        0xB5C0FBCFEC4D3B2F,
        0xE9B5DBA58189DBBC,
        0x3956C25BF348B538,
        0x59F111F1B605D019,
        0x923F82A4AF194F9B,
        0xAB1C5ED5DA6D8118,
        0xD807AA98A3030242,
        0x12835B0145706FBE,
        0x243185BE4EE4B28C,
        0x550C7DC3D5FFB4E2,
        0x72BE5D74F27B896F,
        0x80DEB1FE3B1696B1,
        0x9BDC06A725C71235,
        0xC19BF174CF692694,
        0xE49B69C19EF14AD2,
        0xEFBE4786384F25E3,
        0x0FC19DC68B8CD5B5,
        0x240CA1CC77AC9C65,
        0x2DE92C6F592B0275,
        0x4A7484AA6EA6E483,
        0x5CB0A9DCBD41FBD4,
        0x76F988DA831153B5,
        0x983E5152EE66DFAB,
        0xA831C66D2DB43210,
        0xB00327C898FB213F,
        0xBF597FC7BEEF0EE4,
        0xC6E00BF33DA88FC2,
        0xD5A79147930AA725,
        0x06CA6351E003826F,
        0x142929670A0E6E70,
        0x27B70A8546D22FFC,
        0x2E1B21385C26C926,
        0x4D2C6DFC5AC42AED,
        0x53380D139D95B3DF,
        0x650A73548BAF63DE,
        0x766A0ABB3C77B2A8,
        0x81C2C92E47EDAEE6,
        0x92722C851482353B,
        0xA2BFE8A14CF10364,
        0xA81A664BBC423001,
        0xC24B8B70D0F89791,
        0xC76C51A30654BE30,
        0xD192E819D6EF5218,
        0xD69906245565A910,
        0xF40E35855771202A,
        0x106AA07032BBD1B8,
        0x19A4C116B8D2D0C8,
        0x1E376C085141AB53,
        0x2748774CDF8EEB99,
        0x34B0BCB5E19B48A8,
        0x391C0CB3C5C95A63,
        0x4ED8AA4AE3418ACB,
        0x5B9CCA4F7763E373,
        0x682E6FF3D6B2B8A3,
        0x748F82EE5DEFB2FC,
        0x78A5636F43172F60,
        0x84C87814A1F0AB72,
        0x8CC702081A6439EC,
        0x90BEFFFA23631E28,
        0xA4506CEBDE82BDE9,
        0xBEF9A3F7B2C67915,
        0xC67178F2E372532B,
        0xCA273ECEEA26619C,
        0xD186B8C721C0C207,
        0xEADA7DD6CDE0EB1E,
        0xF57D4F7FEE6ED178,
        0x06F067AA72176FBA,
        0x0A637DC5A2C898A6,
        0x113F9804BEF90DAE,
        0x1B710B35131C471B,
        0x28DB77F523047D84,
        0x32CAAB7B40C72493,
        0x3C9EBE0A15C9BEBC,
        0x431D67C49C100D4C,
        0x4CC5D4BECB3E42B6,
        0x597F299CFC657E2A,
        0x5FCB6FAB3AD6FAEC,
        0x6C44198C4A475817,
    ]
    K: list[Word] = [Word(64, k.to_bytes(8, "big")) for k in __K]

    @staticmethod
    def parse_message(padded_message: bytes) -> list[list[Word]]:
        assert len(padded_message) % 128 == 0
        result = []
        blocks = [
            padded_message[i : i + 128] for i in range(0, len(padded_message), 128)
        ]
        for block in blocks:
            result.append([Word(64, block[i : i + 8]) for i in range(0, 128, 8)])
        return result


def padding_message_512bit(message: bytes, bit_count: int | None = None) -> bytes:
    l = 8 * len(message) if bit_count is None else bit_count
    k = (448 - l - 1) % 512
    M = message + b"\x80" + b"\x00" * ((k - 7) // 8) + l.to_bytes(8, "big")
    return M


def padding_message_1024bit(message: bytes, bit_count: int | None = None) -> bytes:
    l = 8 * len(message) if bit_count is None else bit_count
    k = (896 - l - 1) % 1024
    M = message + b"\x80" + b"\x00" * ((k - 7) // 8) + l.to_bytes(16, "big")
    return M


if __name__ == "__main__":
    print(padding_message_512bit(b"").hex(), len(padding_message_512bit(b"")))
