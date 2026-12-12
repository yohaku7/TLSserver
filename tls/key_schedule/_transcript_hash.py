import secrets

from crypto.hash import SHA256, HashAlgorithm
from crypto.hmac import HMAC
from tls.common import AlertDescription, TLSAlertException
from tls.handshake import MessageHash

__all__ = ["TranscriptHash"]


class TranscriptHash:
    def __init__(self, algorithm: HashAlgorithm):
        self.__algo = algorithm
        self.__context = algorithm()

        self.__empty_digest = algorithm().digest()

        cookie_hmac_key = secrets.token_bytes(SHA256.digest_size)
        self.__cookie_hmac = HMAC(SHA256, cookie_hmac_key)

    @property
    def empty_digest(self) -> bytes:
        return self.__empty_digest

    def binder_digest(self, truncated_client_hello: bytes) -> bytes:
        h = self.__context.copy()
        h.update(truncated_client_hello)
        return h.digest()

    def reset_with_message_hash(self, msg_hash: bytes):
        self.__context = self.__algo()
        self.update(msg_hash)

    def update(self, data: bytes):
        self.__context.update(data)

    def digest(self) -> bytes:
        return self.__context.digest()

    def reset_with_cookie(self, cookie: bytes):
        if not self.verify_cookie(cookie):
            raise TLSAlertException(AlertDescription.illegal_parameter)
        content = cookie[: -SHA256.digest_size]
        msg_hash = MessageHash(content).to_bytes()
        self.reset_with_message_hash(msg_hash)

    def create_cookie(self, raw_client_hello: bytes) -> bytes:
        ch_hash = self.__algo()
        ch_hash.update(raw_client_hello)
        cookie = ch_hash.digest()
        hmac = self.__cookie_hmac.copy()
        hmac.update(cookie)
        cookie += hmac.digest()
        return cookie

    def verify_cookie(self, cookie: bytes) -> bool:
        content = cookie[: -SHA256.digest_size]
        mac = cookie[-SHA256.digest_size :]
        hmac = self.__cookie_hmac.copy()
        hmac.update(content)
        calculated_mac = hmac.digest()
        return secrets.compare_digest(calculated_mac, mac)
