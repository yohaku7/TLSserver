# -*- coding: UTF-8 -*-
# RFC8446 §4.1.2 に基づいたClientHelloとエンコードされた実際のメッセージ（バイト列）。
from dataclasses import dataclass

from alert import Alert, AlertLevel, AlertDescription
from reader.struct import TLSObject, uint16, fixed, vector, variable
from reader.validation_result import ValidationResult

__all__ = ["TLSClientHello"]


@dataclass
class TLSClientHello(TLSObject):
    legacy_version: uint16
    random: fixed[32]
    legacy_session_id: variable[1]
    cipher_suites: vector[2, uint16]
    legacy_compression_methods: variable[1]
    extensions: variable[2]

    def validate(self) -> ValidationResult["TLSClientHello"]:
        if self.legacy_compression_methods != b"\x00":
            return ValidationResult.failure(
                Alert(AlertLevel.fatal, AlertDescription.illegal_parameter)
            )
        return ValidationResult.success(self)
