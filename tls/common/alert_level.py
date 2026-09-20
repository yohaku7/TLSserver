from reader import TLSIntEnum


class AlertLevel(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 1

    warning = 1
    fatal = 2
