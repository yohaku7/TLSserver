from .alert_description import AlertDescription
from .alert_level import AlertLevel

__all__ = ["TLSAlertException", "PeerTLSAlertException"]


class TLSAlertException(Exception):
    def __init__(self, desc: AlertDescription, level: AlertLevel = AlertLevel.fatal):
        self.desc = desc
        self.level = level
        super().__init__(f"{level.name}: {desc.name}")


class PeerTLSAlertException(Exception):
    def __init__(self, desc: AlertDescription, level: AlertLevel = AlertLevel.fatal):
        self.desc = desc
        self.level = level
        super().__init__(f"{level.name}: {desc.name}")
