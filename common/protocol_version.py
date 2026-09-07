from reader.struct import TLSIntEnum


class ProtocolVersion(TLSIntEnum):
    byte_length = 2

    TLS_1_2 = 0x0303
    TLS_1_3 = 0x0304
