from dataclasses import dataclass

from reader.struct import TLSObject

__all__ = ["Alert"]

from tls.common import AlertDescription, AlertLevel


@dataclass
class Alert(TLSObject):
    level: AlertLevel
    description: AlertDescription
