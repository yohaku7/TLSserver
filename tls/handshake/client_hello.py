# -*- coding: UTF-8 -*-
# RFC8446 §4.1.2 に基づいたClientHelloとエンコードされた実際のメッセージ（バイト列）。
from dataclasses import dataclass

from reader.struct import TLSHandshake, fixed, uint16, variable, vector
from tls.common import AlertDescription, HandshakeType, TLSAlertException

__all__ = ["TLSClientHello"]


@dataclass
class TLSClientHello(TLSHandshake):
    handshake_type = HandshakeType.client_hello

    legacy_version: uint16
    random: fixed[32]
    legacy_session_id: variable[1]
    cipher_suites: vector[2, uint16]
    legacy_compression_methods: variable[1]
    extensions: variable[2]

    def validate(self) -> None:
        # refer: RFC9846 §4.2.2
        # A server which receives a legacy_version value not equal to 0x0303
        # MUST abort the handshake with a "protocol_version" alert.
        if self.legacy_version != 0x0303:
            raise TLSAlertException(AlertDescription.protocol_version)

        # For every TLS 1.3 ClientHello, this list MUST contain exactly one byte, set to zero,
        # which corresponds to the "null" compression method in prior versions of TLS.
        # If a TLS 1.3 ClientHello is received with any other value in this field, the server
        # MUST abort the handshake with an "illegal_parameter" alert.
        if self.legacy_compression_methods != b"\x00":
            raise TLSAlertException(AlertDescription.illegal_parameter)
