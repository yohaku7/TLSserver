import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC

from tls.handshake import MessageHash

__all__ = ["TranscriptHash"]


class TranscriptHash:
    def __init__(self, algorithm: hashes.HashAlgorithm):
        self.__algo = algorithm
        self.__context = hashes.Hash(algorithm)

        self.__empty_digest = hashes.Hash(algorithm).finalize()

        cookie_hmac_key = secrets.token_bytes(hashes.SHA256.digest_size)
        self.__cookie_hmac = HMAC(cookie_hmac_key, hashes.SHA256())

    @property
    def empty_digest(self) -> bytes:
        return self.__empty_digest

    @property
    def digest_size(self) -> int:
        return self.__algo.digest_size

    def binder_digest(self, truncated_client_hello: bytes) -> bytes:
        h = self.__context.copy()
        h.update(truncated_client_hello)
        return h.finalize()

    def reset_with_message_hash(self, msg_hash: bytes):
        self.__context = hashes.Hash(self.__algo)
        self.update(msg_hash)

    def update(self, data: bytes):
        self.__context.update(data)

    def digest(self) -> bytes:
        return self.__context.copy().finalize()

    def reset_with_cookie(self, cookie: bytes):
        assert self.verify_cookie(cookie)
        content = cookie[: -self.digest_size]
        msg_hash = MessageHash(content).to_bytes()
        self.reset_with_message_hash(msg_hash)

    def create_cookie(self, raw_client_hello: bytes) -> bytes:
        ch_hash = hashes.Hash(self.__algo)
        ch_hash.update(raw_client_hello)
        cookie = ch_hash.finalize()
        hmac = self.__cookie_hmac.copy()
        hmac.update(cookie)
        cookie += hmac.finalize()
        return cookie

    def verify_cookie(self, cookie: bytes) -> bool:
        content = cookie[: -self.digest_size]
        mac = cookie[-self.digest_size :]
        hmac = self.__cookie_hmac.copy()
        hmac.update(content)
        calculated_mac = hmac.finalize()
        return calculated_mac == mac
