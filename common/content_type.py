from reader.struct import TLSIntEnum


class ContentType(TLSIntEnum):
    byte_length = 1

    invalid = 0
    change_cipher_spec = 20
    alert = 21
    handshake = 22
    application_data = 23
