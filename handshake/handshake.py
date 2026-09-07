# -*- coding: UTF-8 -*-
from dataclasses import dataclass

from alert import Alert, AlertLevel, AlertDescription
from common import HandshakeType

__all__ = ["TLSHandshake"]

from reader.validation_result import ValidationResult


@dataclass(frozen=True)
class TLSHandshake:
    msg_type: int
    length: int
    msg: bytes

    @classmethod
    def from_bytes(cls, data: bytes):
        return TLSHandshake(
            msg_type=int.from_bytes(data[0:1], byteorder="big"),
            length=int.from_bytes(data[1:4], byteorder="big"),
            msg=data[4:],
        )

    def to_bytes(self) -> bytes:
        return (int.to_bytes(self.msg_type, 1)
                + int.to_bytes(self.length, 3)
                + self.msg)

    def validate(self) -> ValidationResult["TLSHandshake"]:
        if self.msg_type not in HandshakeType:
            return ValidationResult.failure(
                Alert(AlertLevel.fatal, AlertDescription.illegal_parameter),
            )
        return ValidationResult.success(self)
