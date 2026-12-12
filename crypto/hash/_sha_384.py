from crypto.hash import Hash
from crypto.hash._sha_algorithm import (HashValue, Word, WordAlgorithm64Bit,
                                        padding_message_1024bit)


class SHA384(Hash):
    block_size = 128
    digest_size = 48

    initial_H: list[int] = [
        0xCBBB9D5DC1059ED8,
        0x629A292A367CD507,
        0x9159015A3070DD17,
        0x152FECD8F70E5939,
        0x67332667FFC00B31,
        0x8EB44A8768581511,
        0xDB0C2E0D64F98FA7,
        0x47B5481DBEFA4FA4,
    ]

    def __init__(self, initial_data: bytes | None = None):
        super().__init__(initial_data)
        self.__H = HashValue(
            *[Word(64, SHA384.initial_H[i].to_bytes(8)) for i in range(8)]
        )
        initial_data = b"" if initial_data is None else initial_data
        self.__bit_count = 8 * len(initial_data)
        initial_blocks = WordAlgorithm64Bit.parse_message(
            initial_data[: -(len(initial_data) % 128)]
        )
        self.__update_hash_context(initial_blocks)
        self.__buffer = initial_data[-(len(initial_data) % 128) :]

    def __compute_hash_block(
        self, block: list[Word], state: HashValue | None = None
    ) -> HashValue:
        assert len(block) == 16
        W = [None for _ in range(80)]
        for t in range(80):
            if 0 <= t <= 15:
                W[t] = block[t]
            else:
                W[t] = (
                    WordAlgorithm64Bit.sigma_1(W[t - 2])
                    + W[t - 7]
                    + WordAlgorithm64Bit.sigma_0(W[t - 15])
                    + W[t - 16]
                )
        H = state if state else self.__H
        a, b, c, d, e, f, g, h = (
            H.a,
            H.b,
            H.c,
            H.d,
            H.e,
            H.f,
            H.g,
            H.h,
        )
        for t in range(80):
            T1 = (
                h
                + WordAlgorithm64Bit.SIGMA_1(e)
                + WordAlgorithm64Bit.Ch(e, f, g)
                + WordAlgorithm64Bit.K[t]
                + W[t]
            )
            T2 = WordAlgorithm64Bit.SIGMA_0(a) + WordAlgorithm64Bit.Maj(a, b, c)
            h = g
            g = f
            f = e
            e = d + T1
            d = c
            c = b
            b = a
            a = T1 + T2

        return HashValue(
            a + H.a,
            b + H.b,
            c + H.c,
            d + H.d,
            e + H.e,
            f + H.f,
            g + H.g,
            h + H.h,
        )

    def __update_hash_context(self, blocks: list[list[Word]]):
        for block in blocks:
            self.__H = self.__compute_hash_block(block)

    def update(self, data: bytes):
        self.__bit_count += 8 * len(data)
        self.__buffer += data
        if len(self.__buffer) >= 128:
            blocks = WordAlgorithm64Bit.parse_message(
                self.__buffer[: -(len(self.__buffer) % 128)]
            )
            self.__update_hash_context(blocks)
            self.__buffer = self.__buffer[-(len(self.__buffer) % 128) :]

    def digest(self) -> bytes:
        padded_msg = padding_message_1024bit(self.__buffer, self.__bit_count)
        blocks = WordAlgorithm64Bit.parse_message(padded_msg)
        H = self.__H
        for block in blocks:
            H = self.__compute_hash_block(block, H)
        return b"".join(
            [
                H.a.data,
                H.b.data,
                H.c.data,
                H.d.data,
                H.e.data,
                H.f.data,
            ]
        )
