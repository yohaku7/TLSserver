from reader.struct import TLSIntEnum


class HandshakeType(TLSIntEnum):
    byte_length = 1

    client_hello = 1
    server_hello = 2

    # Note:
    # このフィールドは IANA のレジストリに定義されていない
    # （hello_retry_request_RESERVED: 6 は定義されている）が、
    # SH と HRR で使用できる Extension が異なること、また HRR が SH と同じ構造なのはミドルボックスとの互換性のため
    # であるという事情を踏まえ、フィールドを定義する。
    hello_retry_request = 2
    new_session_ticket = 4
    end_of_early_data = 5
    encrypted_extensions = 8
    certificate = 11
    certificate_request = 13
    certificate_verify = 15
    finished = 20
    key_update = 24
    message_hash = 254
