from dataclasses import dataclass

from reader.struct import TLSHandshake, fixed, uint8, uint16, variable
from tls.common import AlertDescription, HandshakeType, TLSAlertException

__all__ = ["TLSServerHello"]


@dataclass
class TLSServerHello(TLSHandshake):
    handshake_type = HandshakeType.server_hello

    legacy_version: uint16
    random: fixed[32]
    legacy_session_id_echo: variable[1]
    cipher_suite: uint16
    legacy_compression_method: uint8
    extensions: variable[2]

    def validate(self) -> None:
        # refer: RFC9846 §4.2.3
        # A single byte which MUST have the value 0. If a TLS 1.3 ServerHello is received with any other value
        # in this field, the client MUST abort the handshake with an "illegal_parameter" alert.
        if self.legacy_compression_method != 0:
            raise TLSAlertException(AlertDescription.illegal_parameter)

    @property
    def is_hello_retry_request(self) -> bool:
        return self.random == bytes.fromhex(
            "CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91"
            "C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C"
        )
