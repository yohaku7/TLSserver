# refer: NIST FIPS 180-4 (https://doi.org/10.6028/NIST.FIPS.180-4)
from ._hash import Hash
from ._sha_algorithm import (HashValue, Word, WordAlgorithm32Bit,
                             padding_message_512bit)


class SHA256(Hash):
    block_size = 64
    digest_size = 32

    initial_H: list[int] = [
        0x6A09E667,
        0xBB67AE85,
        0x3C6EF372,
        0xA54FF53A,
        0x510E527F,
        0x9B05688C,
        0x1F83D9AB,
        0x5BE0CD19,
    ]

    def __init__(self, initial_data: bytes | None = None):
        super().__init__(initial_data)
        self.__H = HashValue(
            *[Word(32, SHA256.initial_H[i].to_bytes(4)) for i in range(8)]
        )
        initial_data = b"" if initial_data is None else initial_data
        self.__bit_count = 8 * len(initial_data)
        initial_blocks = WordAlgorithm32Bit.parse_message(
            initial_data[: -(len(initial_data) % 64)]
        )
        self.__update_hash_context(initial_blocks)
        self.__buffer = initial_data[-(len(initial_data) % 64) :]

    def __compute_hash_block(
        self, block: list[Word], state: HashValue | None = None
    ) -> HashValue:
        assert len(block) == 16
        W = [None for _ in range(64)]
        for t in range(64):
            if 0 <= t <= 15:
                W[t] = block[t]
            else:
                W[t] = (
                    WordAlgorithm32Bit.sigma_1(W[t - 2])
                    + W[t - 7]
                    + WordAlgorithm32Bit.sigma_0(W[t - 15])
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
        for t in range(64):
            T1 = (
                h
                + WordAlgorithm32Bit.SIGMA_1(e)
                + WordAlgorithm32Bit.Ch(e, f, g)
                + WordAlgorithm32Bit.K[t]
                + W[t]
            )
            T2 = WordAlgorithm32Bit.SIGMA_0(a) + WordAlgorithm32Bit.Maj(a, b, c)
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
        if len(self.__buffer) >= 64:
            blocks = WordAlgorithm32Bit.parse_message(
                self.__buffer[: -(len(self.__buffer) % 64)]
            )
            self.__update_hash_context(blocks)
            self.__buffer = self.__buffer[-(len(self.__buffer) % 64) :]

    def digest(self) -> bytes:
        padded_msg = padding_message_512bit(self.__buffer, self.__bit_count)
        blocks = WordAlgorithm32Bit.parse_message(padded_msg)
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
                H.g.data,
                H.h.data,
            ]
        )
