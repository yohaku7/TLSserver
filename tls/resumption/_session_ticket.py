import secrets

from crypto.aes import AES128
from crypto.aes.gcm import GCM
from crypto.hash import SHA256
from crypto.hkdf import HKDF
from reader import BytesReader

__all__ = ["SessionTicketManager"]


# ticket の構造を下図に示す。
# +------------------+---------------+--------------------------------------------+
# |                  |               |                                            |
# | Key ID (4 bytes) | IV (16 bytes) |        Ciphertext Length (2 bytes)         |
# |                  |               |                                            |
# +------------------+-------+-------+-------------+------------------------------+
# |                          |                     |                              |
# | Ticket Age Add (4 bytes) | PSK Length (1 byte) | Pre Shared Key (32/48 bytes) |
# |                          |                     |                              |
# +--------------------------+---------------------+------------------------------+
# |                                                                               |
# |                            Tag (AES-GCM, 16 bytes)                            |
# |                                                                               |
# +-------------------------------------------------------------------------------+
# 2 段目（Ticket Age Add ～ Pre Shared Key）は AES-GCM で暗号化されている。
# Key ID と IV は追加認証データ（AAD）として扱う。


class SessionTicketManager:
    def __init__(self):
        self.key_id: int = 0

        with open("./temp/stek.key", mode="rb") as f:
            self.st_master_key = f.read()

        self.__hash_algo = SHA256
        self.__digest_size = self.__hash_algo.digest_size

        self.st_master_key = HKDF.extract(
            secrets.token_bytes(self.__digest_size),
            self.st_master_key,
            self.__hash_algo,
        )
        self.ticket_key = HKDF.expand(
            self.st_master_key, b"st psk enc", 16, self.__hash_algo
        )
        self.aes = AES128(self.ticket_key)

    def create_ticket(self, ticket_age_add: int, psk: bytes) -> bytes:
        iv = secrets.token_bytes(16)
        key_id = self.key_id.to_bytes(4, "big")

        ticket = b""
        ticket += key_id
        ticket += iv
        plaintext = ticket_age_add.to_bytes(4, "big") + len(psk).to_bytes(1, "big") + psk
        gcm = GCM(self.aes, iv)
        ciphertext, tag = gcm.encrypt(key_id + iv, plaintext, 16)
        ticket += len(ciphertext).to_bytes(2, "big")
        ticket += ciphertext
        ticket += tag
        self.key_id += 1
        return ticket

    def decrypt_ticket(self, ticket: bytes) -> tuple[bytes, int] | None:
        if len(ticket) < 16:
            return None

        tag = ticket[-16:]
        try:
            br = BytesReader(ticket[:-16])
            key_id, iv, encrypted = (
                br.fixed(4),
                br.fixed(16),
                br.variable(2),
            )
            gcm = GCM(self.aes, iv)
            plaintext, valid = gcm.decrypt(key_id + iv, encrypted, tag)
            if not valid:
                # refer: RFC9846 §4.3.11
                # Any unknown PSKs
                # (e.g., ones not in the PSK database or encrypted with an unknown key)
                # SHOULD simply be ignored.
                return None
            br = BytesReader(plaintext)
            ticket_age_add, psk = (
                br.uint32(),
                br.variable(1),
            )
        except (EOFError, ValueError):
            return None
        return psk, ticket_age_add
