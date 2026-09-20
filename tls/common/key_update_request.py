from reader import TLSIntEnum

__all__ = ["KeyUpdateRequest"]


class KeyUpdateRequest(TLSIntEnum):
    @classmethod
    def byte_length(cls) -> int:
        return 1

    update_not_requested = 0
    update_requested = 1
