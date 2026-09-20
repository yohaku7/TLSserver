from reader import TLSIntEnum

__all__ = ["ECPointFormat"]


class ECPointFormat(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 1

    uncompressed = 0
    ansiX962_compressed_prime = 1
    ansiX962_compressed_char2 = 2
