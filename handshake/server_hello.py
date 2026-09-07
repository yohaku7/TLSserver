from dataclasses import dataclass

from alert import Alert, AlertLevel, AlertDescription
from reader.struct import TLSObject, uint16, fixed, variable, uint8
from reader.validation_result import ValidationResult

__all__ = ["TLSServerHello"]


@dataclass
class TLSServerHello(TLSObject):
    legacy_version: uint16
    random: fixed[32]
    legacy_session_id_echo: variable[1]
    cipher_suite: uint16
    legacy_compression_method: uint8
    extensions: variable[2]

    def validate(self) -> ValidationResult["TLSServerHello"]:
        if self.legacy_compression_method != 0:
            return ValidationResult.failure(
                Alert(AlertLevel.fatal, AlertDescription.illegal_parameter)
            )
        return ValidationResult.success(self)

    @property
    def is_hello_retry_request(self) -> bool:
        return self.random == bytes.fromhex("CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91"
                                            "C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C")
