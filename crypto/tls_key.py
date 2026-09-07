import math
import secrets
from dataclasses import dataclass
from enum import Enum, auto
from typing import Literal

from Crypto.Util.number import long_to_bytes
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.hmac import HMAC, hashes
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from common import HandshakeType
from crypto import elliptic
from crypto.aes import AES128
from crypto.gcm import GCM
from crypto.x25519 import X25519, X25519PublicKey
from handshake.handshake import TLSHandshake
from reader import BytesReader
from reader.struct import TLSObject, uint16, variable

SHA256_HASH_LEN: int = 32


class SessionTicket:
    def __init__(self):
        self.key_id: int = 0

        with open("./temp/stek.key", mode="rb") as f:
            self.st_master_key = f.read()

        self.__hash_algo = hashes.Hash(hashes.SHA256())
        self.__digest_size = self.__hash_algo.algorithm.digest_size

        self.st_master_key = HKDF.HKDF_Extract((0).to_bytes(self.__digest_size, "big"),
                                               self.st_master_key)

        self.ticket_key = HKDF.HKDF_Expand(self.st_master_key,
                                         b"st psk enc",
                                           16)

        self.aes = AES128(self.ticket_key)

    # ticket の構造を下図に示す。
    # +------------------+---------------+--------------------------+
    # |                  |               |                          |
    # | Key ID (4 bytes) | IV (16 bytes) | Ticket Age Add (4 bytes) |
    # |                  |               |                          |
    # +------------------+---+-----------+----------+---------------+
    # |                      |    Encrypted PSK     |               |
    # | PSK Length (1 byte)  |          +           | Tag (AES-GCM) |
    # |                      |       Padding        |               |
    # +----------------------+----------------------+---------------+
    def create_ticket(self, ticket_age_add: int, psk: bytes) -> bytes:
        iv = secrets.token_bytes(16)
        key_id = self.key_id.to_bytes(4, "big")

        ticket = b""
        ticket += key_id
        ticket += iv
        plaintext = long_to_bytes(ticket_age_add, 4) + long_to_bytes(len(psk), 1) + psk
        gcm = GCM(self.aes, iv)
        ciphertext, tag = gcm.encrypt(key_id + iv, plaintext, 16)
        ticket += long_to_bytes(len(ciphertext), 2)
        ticket += ciphertext
        ticket += tag
        self.key_id += 1
        return ticket

    def decrypt_ticket(self, ticket: bytes) -> tuple[bytes, int]:
        tag = ticket[-16:]
        br = BytesReader(ticket[:-16])
        key_id, iv, encrypted = (
            br.fixed(4),
            br.fixed(16),
            br.vector(2),
        )
        gcm = GCM(self.aes, iv)
        plaintext, valid = gcm.decrypt(key_id + iv, encrypted, tag)
        br = BytesReader(plaintext)
        ticket_age_add, psk = (
            br.uint32(),
            br.vector(1),
        )
        return psk, ticket_age_add


class TranscriptHash:
    def __init__(self, algorithm: hashes.HashAlgorithm):
        self.__algo = algorithm
        self.__context = hashes.Hash(algorithm)

        self.__empty_digest = hashes.Hash(algorithm).finalize()

        # 簡単のため、Cookie の HMAC ハッシュ関数を Transcript Hash と同じにする
        self.__cookie_hmac_key = secrets.token_bytes(self.digest_size)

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
        content = cookie[:-self.digest_size]
        msg_hash = TLSHandshake(
            HandshakeType.message_hash,
            self.digest_size,
            content,
        ).to_bytes()
        self.reset_with_message_hash(msg_hash)

    def create_cookie(self, raw_client_hello: bytes) -> bytes:
        ch_hash = hashes.Hash(self.__algo)
        ch_hash.update(raw_client_hello)
        cookie = ch_hash.finalize()
        mac = HKDF.HMAC(self.__cookie_hmac_key, cookie)
        cookie += mac
        return cookie

    def verify_cookie(self, cookie: bytes) -> bool:
        content = cookie[:-self.digest_size]
        mac = cookie[-self.digest_size:]
        calculated_mac = HKDF.HMAC(self.__cookie_hmac_key, content)
        return calculated_mac == mac


class HKDF:
    @dataclass
    class HkdfLabel(TLSObject):
        length: uint16
        label: variable[1]
        context: variable[1]

    @staticmethod
    def HMAC(key: bytes, data: bytes):
        hmac = HMAC(key, hashes.SHA256())
        hmac.update(data)
        return hmac.finalize()

    @staticmethod
    def HKDF_Extract(salt: bytes, ikm: bytes) -> bytes:
        # RFC5869 §2.2
        return HKDF.HMAC(salt, ikm)

    @staticmethod
    def HKDF_Expand(extracted_key: bytes, context: bytes, length: int) -> bytes:
        # RFC5869 §2.3
        def _T(n: int):
            if n == 0:
                return b""
            else:
                hmac = HMAC(extracted_key, hashes.SHA256())
                hmac.update(_T(n - 1) + context + long_to_bytes(n))
                return hmac.finalize()

        N = math.ceil(length / SHA256_HASH_LEN)
        T = b""
        for n in range(1, N + 1):
            T += _T(n)
        return T[:length]

    @staticmethod
    def HKDF_Expand_Label(secret: bytes, label: bytes, context: bytes, length: int):
        # refer: RFC8446 §7.1
        hkdf_label = HKDF.HkdfLabel(length, b"tls13 " + label, context).to_bytes()
        return HKDF.HKDF_Expand(secret, hkdf_label, length)


class RecordKeyKind(Enum):
    PLAINTEXT = auto()
    EARLY = auto()
    HANDSHAKE = auto()
    APPLICATION = auto()


@dataclass
class RecordKeyState:
    kind: RecordKeyKind
    key: bytes | None = None
    iv: bytes | None = None
    seq: int = 0

    def __post_init__(self):
        if self.kind != RecordKeyKind.PLAINTEXT:
            if not self.key or not self.iv:
                raise ValueError("Key or IV is not set")

    @property
    def nonce(self):
        if not self.iv:
            raise ValueError("IV is not set")

        # RFC8446 §5.3, RFC5116 §5.1
        iv_length = 12  # RFC5116 §5.1
        seq_bin = long_to_bytes(self.seq, iv_length)
        return bytes(x1 ^ x2 for x1, x2 in zip(self.iv, seq_bin))

    def encrypt(self, data: bytes, additional_data: bytes):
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

    def decrypt(self, data: bytes, additional_data: bytes):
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


class KeySchedule:
    def __init__(self):
        self.__transcript = TranscriptHash(hashes.SHA256())

        self.x25519_shared_key: bytes = b""
        self.x25519: X25519 = X25519()

        self.__secret_state: bytes = b""

        self.__binder_key: bytes = b""
        self.early_secret: bytes = b""
        self.client_early_traffic_secret: bytes = b""
        self.early_exporter_master_secret: bytes = b""
        self.client_handshake_traffic_secret: bytes = b""
        self.server_handshake_traffic_secret: bytes = b""
        self.master_secret: bytes = b""
        self.client_application_traffic_secret: bytes = b""
        self.server_application_traffic_secret: bytes = b""
        self.exporter_master_secret: bytes = b""
        self.resumption_master_secret: bytes = b""
        self.__psk: bytes = b""
        
        self.__zeros = (0).to_bytes(self.transcript.digest_size, "big")

    @property
    def binder_key(self) -> bytes:
        if self.__binder_key == b"":
            raise RuntimeError("binder_key not derived")
        return self.__binder_key

    @property
    def negotiated_psk(self) -> bool:
        return self.__psk != b""

    @property
    def psk(self) -> bytes:
        if self.__psk == b"":
            return self.__zeros
        return self.__psk

    @psk.setter
    def psk(self, value: bytes):
        assert len(value) == self.transcript.digest_size
        self.__psk = value

    @property
    def transcript(self):
        return self.__transcript

    def Derive_Secret(self, secret: bytes, label: bytes, t_hash: bytes) -> bytes:
        return HKDF.HKDF_Expand_Label(secret, label, t_hash, self.transcript.digest_size)

    def derive_binder_key(self):
        early_secret = HKDF.HKDF_Extract(self.__zeros, self.psk)
        self.__binder_key = self.Derive_Secret(early_secret, b"res binder", self.transcript.empty_digest)

    def derive_early_secrets(self):
        early_secret = HKDF.HKDF_Extract(self.__zeros, self.psk)

        self.client_early_traffic_secret = self.Derive_Secret(early_secret,
                                                       b"c e traffic",
                                                              self.transcript.digest())
        self.early_exporter_master_secret = self.Derive_Secret(early_secret,
                                                        b"e exp master",
                                                               self.transcript.digest())

        self.__secret_state = self.Derive_Secret(early_secret, b"derived", self.transcript.empty_digest)

    def derive_handshake_secrets(self, shared_secret: bytes):
        handshake_secret = HKDF.HKDF_Extract(self.__secret_state, shared_secret)

        self.client_handshake_traffic_secret = self.Derive_Secret(handshake_secret,
                                                                  b"c hs traffic",
                                                                  self.transcript.digest())
        self.server_handshake_traffic_secret = self.Derive_Secret(handshake_secret,
                                                                  b"s hs traffic",
                                                                  self.transcript.digest())

        self.__secret_state = self.Derive_Secret(handshake_secret, b"derived", self.transcript.empty_digest)

    def derive_application_secrets(self):
        self.master_secret = HKDF.HKDF_Extract(self.__secret_state, self.__zeros)
        self.client_application_traffic_secret = (
            self.Derive_Secret(self.master_secret,
                               b"c ap traffic",
                               self.transcript.digest())
        )
        self.server_application_traffic_secret = (
            self.Derive_Secret(self.master_secret,
                               b"s ap traffic",
                               self.transcript.digest())
        )
        self.exporter_master_secret = self.Derive_Secret(self.master_secret,
                                                         b"exp master",
                                                         self.transcript.digest())

    def derive_resumption_secret(self):
        assert self.master_secret is not None
        self.resumption_master_secret = self.Derive_Secret(
            self.master_secret,
            b"res master",
            self.__transcript.digest(),
        )

    def update_application_secrets(self, side: Literal["server", "client"]):
        if side == "server":
            server = self.server_application_traffic_secret
            self.server_application_traffic_secret = HKDF.HKDF_Expand_Label(
                server, b"traffic upd", b"", self.transcript.digest_size
            )
        else:
            client = self.client_application_traffic_secret
            self.client_application_traffic_secret = HKDF.HKDF_Expand_Label(
                client, b"traffic upd", b"", self.transcript.digest_size
            )

    def derive_finished_key(self, side: Literal["server", "client"]) -> bytes:
        if side == "server":
            return HKDF.HKDF_Expand_Label(self.server_handshake_traffic_secret,
                                          b"finished",
                                          b"",
                                          self.transcript.digest_size)
        else:
            return HKDF.HKDF_Expand_Label(self.client_handshake_traffic_secret,
                                          b"finished",
                                          b"",
                                          self.transcript.digest_size)

    def derive_psk(self, ticket_nonce: bytes) -> bytes:
        return self.Derive_Secret(self.resumption_master_secret, b"resumption", ticket_nonce)

    def exchange_key_x25519(self, key: bytes):
        client_x25519_public_key = X25519PublicKey.from_bytes(key)
        self.x25519_shared_key = self.x25519.exchange(client_x25519_public_key)

    def verify_psk_binder(self, truncated_client_hello: bytes, binder_entry: bytes) -> bool:
        # RFC8446 §4.2.11.2
        binder_finished_key = HKDF.HKDF_Expand_Label(
            self.binder_key,
            b"finished",
            b"",
            self.transcript.digest_size
        )
        verify_data = HKDF.HMAC(
            binder_finished_key,
            self.transcript.binder_digest(truncated_client_hello),
        )
        return verify_data == binder_entry


class TLSConnectionKey:
    def __init__(self):
        self.__recv_key_state = RecordKeyState(RecordKeyKind.PLAINTEXT)
        self.__send_key_state = RecordKeyState(RecordKeyKind.PLAINTEXT)

    def __make_key(self, secret: bytes) -> tuple[bytes, bytes]:
        write_key = HKDF.HKDF_Expand_Label(secret, b"key", b"", 16)
        write_iv = HKDF.HKDF_Expand_Label(secret, b"iv", b"", 12)

        return write_key, write_iv

    @property
    def recv_key(self):
        return self.__recv_key_state

    @property
    def send_key(self):
        return self.__send_key_state

    def install_recv_key(self, kind: RecordKeyKind, secret: bytes):
        key, iv = self.__make_key(secret)
        state = RecordKeyState(kind, key, iv)
        self.__recv_key_state = state

    def install_send_key(self, kind: RecordKeyKind, secret: bytes):
        key, iv = self.__make_key(secret)
        state = RecordKeyState(kind, key, iv)
        self.__send_key_state = state

    @staticmethod
    def Transcript_Hash(data: bytes):
        sha256 = hashes.Hash(hashes.SHA256())
        sha256.update(data)
        return sha256.finalize()

    def update_application_key(self, side: Literal["server", "client"], secret: bytes):
        if side == "server":
            self.install_send_key(RecordKeyKind.APPLICATION, secret)
        else:
            self.install_recv_key(RecordKeyKind.APPLICATION, secret)

    def encrypt(self, data: bytes, additional_data: bytes, sender: Literal["send", "recv"]):
        if sender == "send":
            return self.__send_key_state.encrypt(data, additional_data)
        elif sender == "recv":
            return self.__recv_key_state.encrypt(data, additional_data)
        raise ValueError

    def decrypt(self, data: bytes, additional_data: bytes, sender: Literal["send", "recv"]):
        if sender == "send":
            return self.__send_key_state.decrypt(data, additional_data)
        elif sender == "recv":
            return self.__recv_key_state.decrypt(data, additional_data)
        raise ValueError


class TLSCertificateManager:
    def __init__(self, private_key_path: str, cert_path: str):
        with open(private_key_path, "rb") as f:
            key = f.read()
            key = load_pem_private_key(key, None)
        self.__private_key = elliptic.ECPrivateKey(key.private_numbers().private_value, elliptic.secp256r1)
        self.__public_key = self.__private_key.public_key()

        with open(cert_path, "rb") as f:
            cert = f.read()
            cert = x509.load_pem_x509_certificate(cert)
        self.__cert = cert.public_bytes(serialization.Encoding.DER)

    def sign(self, content: bytes) -> bytes:
        return self.__private_key.sign(content).encode()

    @property
    def public_key(self):
        return self.__public_key

    @property
    def cert(self) -> bytes:
        return self.__cert


def main():
    # お借りしました:
    # https://github.com/elliptic-shiho/tls13/blob/816fb6ee584965806ecbb9ecab249fd45e07c702/src/tls/crypto/cipher_suite.rs#L204-L219
    initial_secret = bytes.fromhex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
    client_initial_secret = bytes.fromhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    actual = HKDF.HKDF_Expand_Label(initial_secret, b"client in", b"", SHA256_HASH_LEN)
    assert actual == client_initial_secret


if __name__ == '__main__':
    main()
