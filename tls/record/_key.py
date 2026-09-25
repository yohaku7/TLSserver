from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum, auto
from typing import ClassVar

from crypto.aes import AES128, AES256
from crypto.aes.gcm import GCM

__all__ = [
    "RecordKeyKind",
    "RecordKeyState",
    "PlainRecordKeyState",
    "AES128GCMRecordKeyState",
    "AES256GCMRecordKeyState",
]


class RecordKeyKind(Enum):
    PLAINTEXT = auto()
    EARLY = auto()
    HANDSHAKE = auto()
    APPLICATION = auto()


@dataclass
class RecordKeyState(ABC):
    kind: RecordKeyKind
    secret: bytes | None = None
    key: bytes | None = None
    iv: bytes | None = None
    seq: int = 0

    key_length: ClassVar[int]

    def __post_init__(self):
        if self.kind != RecordKeyKind.PLAINTEXT:
            if not self.secret or not self.key or not self.iv:
                raise ValueError("Key or IV is not set")

    @property
    def nonce(self):
        if not self.iv:
            raise ValueError("IV is not set")

        # RFC8446 §5.3, RFC5116 §5.1
        iv_length = 12  # RFC5116 §5.1
        seq_bin = self.seq.to_bytes(iv_length, "big")
        return bytes(x1 ^ x2 for x1, x2 in zip(self.iv, seq_bin))

    @abstractmethod
    def encrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bytes]:
        pass

    @abstractmethod
    def decrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bool]:
        pass


@dataclass
class PlainRecordKeyState(RecordKeyState):
    kind = RecordKeyKind.PLAINTEXT

    @property
    def key_length(self) -> int:
        raise RuntimeError("plain record key has no key")

    def encrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bytes]:
        raise RuntimeError("plain record key can't encrypt data")

    def decrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bool]:
        raise RuntimeError("plain record key can't decrypt data")


@dataclass
class AES128GCMRecordKeyState(RecordKeyState):
    key_length = 16

    def encrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bytes]:
        """
        RFC 8446 に則って data を暗号化する。
        :param data: 暗号化するバイト列。
        :param additional_data: AES-GCM の additional_data。
        :return: 暗号文。
        """
        if self.kind == RecordKeyKind.PLAINTEXT:
            raise ValueError("Record Key State is PLAINTEXT")
        if self.key is None or self.iv is None:
            raise ValueError("Key or IV is not set")

        # RFC5116 §5.1
        gcm = GCM(AES128(self.key), self.nonce)
        encrypted = gcm.encrypt(additional_data, data, 16)
        self.seq += 1
        return encrypted

    def decrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bool]:
        """
        RFC 8446 に則って TLSCiphertext を復号する。
        :param data: 暗号文。
        :param additional_data: AES-GCM の additional_data。
        :return: (平文, 認証に成功したか) のタプル。認証に失敗した場合、平文の中身は未定義。
        """
        if self.kind == RecordKeyKind.PLAINTEXT:
            raise ValueError("Record Key State is PLAINTEXT")
        if self.key is None or self.iv is None:
            raise ValueError("Key or IV is not set")

        tag = data[-16:]
        ciphertext = data[:-16]

        # RFC5116 §5.1
        gcm = GCM(AES128(self.key), self.nonce)
        decrypted, valid = gcm.decrypt(additional_data, ciphertext, tag)
        if valid:
            self.seq += 1
        return decrypted, valid


@dataclass
class AES256GCMRecordKeyState(RecordKeyState):
    key_length = 32

    def encrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bytes]:
        """
        RFC 8446 に則って data を暗号化する。
        :param data: 暗号化するバイト列。
        :param additional_data: AES-GCM の additional_data。
        :return: 暗号文。
        """
        if self.kind == RecordKeyKind.PLAINTEXT:
            raise ValueError("Record Key State is PLAINTEXT")
        if self.key is None or self.iv is None:
            raise ValueError("Key or IV is not set")

        # RFC5116 §5.1
        gcm = GCM(AES256(self.key), self.nonce)
        encrypted = gcm.encrypt(additional_data, data, 16)
        self.seq += 1
        return encrypted

    def decrypt(self, data: bytes, additional_data: bytes) -> tuple[bytes, bool]:
        """
        RFC 8446 に則って TLSCiphertext を復号する。
        :param data: 暗号文。
        :param additional_data: AES-GCM の additional_data。
        :return: (平文, 認証に成功したか) のタプル。認証に失敗した場合、平文の中身は未定義。
        """
        if self.kind == RecordKeyKind.PLAINTEXT:
            raise ValueError("Record Key State is PLAINTEXT")
        if self.key is None or self.iv is None:
            raise ValueError("Key or IV is not set")

        tag = data[-16:]
        ciphertext = data[:-16]

        # RFC5116 §5.1
        gcm = GCM(AES256(self.key), self.nonce)
        decrypted, valid = gcm.decrypt(additional_data, ciphertext, tag)
        if valid:
            self.seq += 1
        return decrypted, valid
