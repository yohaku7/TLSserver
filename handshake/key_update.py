from dataclasses import dataclass

from alert import Alert, AlertLevel, AlertDescription
from reader.struct import TLSIntEnum, TLSObject
from reader.validation_result import ValidationResult

__all__ = ["TLSKeyUpdate", "KeyUpdateRequest"]


class KeyUpdateRequest(TLSIntEnum):
    byte_length = 1

    update_not_requested = 0
    update_requested = 1


@dataclass
class TLSKeyUpdate(TLSObject):
    request_update: KeyUpdateRequest

    def validate(self) -> ValidationResult["TLSKeyUpdate"]:
        if self.request_update not in KeyUpdateRequest:
            return ValidationResult.failure(
                Alert(AlertLevel.fatal, AlertDescription.illegal_parameter)
            )
        return ValidationResult.success(self)
