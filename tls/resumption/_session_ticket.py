import secrets

from cryptography.hazmat.primitives import hashes

from crypto.aes import AES128
from crypto.aes.gcm import GCM
from crypto.hkdf import HKDF
from Crypto.Util.number import long_to_bytes
from reader import BytesReader

__all__ = ["SessionTicketManager"]


# ticket の構造を下図に示す。
# +------------------+---------------+--------------------------+
# |                  |               |                          |
# | Key ID (4 bytes) | IV (16 bytes) | Ticket Age Add (4 bytes) |
# |                  |               |                          |
# +------------------+---+-----------+----------+---------------+
# |                      |                      |               |
# | PSK Length (1 byte)  |    Pre Shared Key    | Tag (AES-GCM) |
# |                      |                      |               |
# +----------------------+----------------------+---------------+
# ここで、Ticket Age Add 以降の部分は暗号化されている。


class SessionTicketManager:
    def __init__(self):
        self.key_id: int = 0

        with open("./temp/stek.key", mode="rb") as f:
            self.st_master_key = f.read()

        self.__hash_algo = hashes.SHA256()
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
            br.variable(2),
        )
        gcm = GCM(self.aes, iv)
        plaintext, valid = gcm.decrypt(key_id + iv, encrypted, tag)
        br = BytesReader(plaintext)
        ticket_age_add, psk = (
            br.uint32(),
            br.variable(1),
        )
        return psk, ticket_age_add
