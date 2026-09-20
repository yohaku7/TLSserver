from reader import TLSIntEnum

__all__ = ["ProtocolVersion"]


class ProtocolVersion(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 2

    TLS_1_2 = 0x0303
    TLS_1_3 = 0x0304
