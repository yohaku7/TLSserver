from dataclasses import dataclass

from reader.struct import TLSHandshake
from tls.common import AlertDescription, HandshakeType, TLSAlertException
from tls.common.key_update_request import KeyUpdateRequest

__all__ = ["TLSKeyUpdate"]


@dataclass
class TLSKeyUpdate(TLSHandshake):
    handshake_type = HandshakeType.key_update

    request_update: KeyUpdateRequest

    def validate(self) -> None:
        # refer: RFC9846 §4.7.3
        # Indicates whether the recipient of the KeyUpdate should respond with its own KeyUpdate.
        # If an implementation receives any other value, it MUST terminate the connection
        # with an "illegal_parameter" alert.
        if self.request_update not in KeyUpdateRequest:
            raise TLSAlertException(AlertDescription.illegal_parameter)
