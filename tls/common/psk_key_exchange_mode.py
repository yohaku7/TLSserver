from reader import TLSIntEnum

__all__ = ["PskKeyExchangeMode"]


class PskKeyExchangeMode(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 1

    psk_ke = 0
    psk_dhe_ke = 1
