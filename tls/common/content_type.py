from reader import TLSIntEnum

__all__ = ["ContentType"]


class ContentType(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 1

    invalid = 0
    change_cipher_spec = 20
    alert = 21
    handshake = 22
    application_data = 23
