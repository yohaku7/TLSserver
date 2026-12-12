from typing import Literal

from crypto.hash import HashAlgorithm
from crypto.hkdf import HKDF
from crypto.hmac import HMAC
from tls.key_log import TLSKeyLogFileLabel, TLSKeyLogger

from ._hkdf_expand_label import hkdf_expand_label
from ._transcript_hash import TranscriptHash

__all__ = ["KeySchedule"]


class KeySchedule:
    def __init__(
        self,
        hash_algorithm: HashAlgorithm,
        client_hello_random: bytes | None = None,
        key_log_file_path: str | None = None,
    ):
        self.__transcript = TranscriptHash(hash_algorithm)
        self.digest_size = hash_algorithm.digest_size
        self.__hash_algo = hash_algorithm
        self.empty_digest = hash_algorithm().digest()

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

        self.__zeros = (0).to_bytes(self.digest_size)

        if client_hello_random is not None and key_log_file_path is not None:
            self.__key_log = TLSKeyLogger(key_log_file_path, client_hello_random)
        else:
            self.__key_log = None

    @property
    def transcript(self):
        return self.__transcript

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
            return (0).to_bytes(self.digest_size, "big")
        return self.__psk

    @psk.setter
    def psk(self, value: bytes):
        assert len(value) == self.digest_size
        self.__psk = value

    def Derive_Secret(self, secret: bytes, label: bytes, t_hash: bytes) -> bytes:
        return hkdf_expand_label(
            self.__hash_algo, secret, label, t_hash, self.digest_size
        )

    def derive_binder_key(self):
        early_secret = HKDF.extract(self.__zeros, self.psk, self.__hash_algo)
        self.__binder_key = self.Derive_Secret(
            early_secret, b"res binder", self.empty_digest
        )

    def derive_early_secrets(self):
        early_secret = HKDF.extract(self.__zeros, self.psk, self.__hash_algo)

        self.client_early_traffic_secret = self.Derive_Secret(
            early_secret, b"c e traffic", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.CLIENT_EARLY_TRAFFIC_SECRET,
            self.client_early_traffic_secret,
        )
        self.early_exporter_master_secret = self.Derive_Secret(
            early_secret, b"e exp master", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.EARLY_EXPORTER_SECRET, self.early_exporter_master_secret
        )

        self.__secret_state = self.Derive_Secret(
            early_secret, b"derived", self.empty_digest
        )

    def derive_handshake_secrets(self, shared_secret: bytes):
        handshake_secret = HKDF.extract(
            self.__secret_state, shared_secret, self.__hash_algo
        )

        self.client_handshake_traffic_secret = self.Derive_Secret(
            handshake_secret, b"c hs traffic", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.CLIENT_HANDSHAKE_TRAFFIC_SECRET,
            self.client_handshake_traffic_secret,
        )
        self.server_handshake_traffic_secret = self.Derive_Secret(
            handshake_secret, b"s hs traffic", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.SERVER_HANDSHAKE_TRAFFIC_SECRET,
            self.server_handshake_traffic_secret,
        )

        self.__secret_state = self.Derive_Secret(
            handshake_secret, b"derived", self.empty_digest
        )

    def derive_application_secrets(self):
        self.master_secret = HKDF.extract(
            self.__secret_state, self.__zeros, self.__hash_algo
        )
        self.client_application_traffic_secret = self.Derive_Secret(
            self.master_secret, b"c ap traffic", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.CLIENT_TRAFFIC_SECRET_0,
            self.client_application_traffic_secret,
        )
        self.server_application_traffic_secret = self.Derive_Secret(
            self.master_secret, b"s ap traffic", self.transcript.digest()
        )
        self._write_log(
            TLSKeyLogFileLabel.SERVER_TRAFFIC_SECRET_0,
            self.server_application_traffic_secret,
        )
        self.exporter_master_secret = self.Derive_Secret(
            self.master_secret, b"exp master", self.transcript.digest()
        )
        self._write_log(TLSKeyLogFileLabel.EXPORTER_SECRET, self.exporter_master_secret)

    def derive_resumption_secret(self):
        assert self.master_secret is not None
        self.resumption_master_secret = self.Derive_Secret(
            self.master_secret,
            b"res master",
            self.transcript.digest(),
        )

    def derive_finished_verify_data(self, side: Literal["server", "client"]) -> bytes:
        if side == "server":
            finished_key = hkdf_expand_label(
                self.__hash_algo,
                self.server_handshake_traffic_secret,
                b"finished",
                b"",
                self.digest_size,
            )
        else:
            finished_key = hkdf_expand_label(
                self.__hash_algo,
                self.client_handshake_traffic_secret,
                b"finished",
                b"",
                self.digest_size,
            )
        hmac = HMAC(self.__hash_algo, finished_key)
        hmac.update(self.transcript.digest())
        return hmac.digest()

    def derive_psk(self, ticket_nonce: bytes) -> bytes:
        return self.Derive_Secret(
            self.resumption_master_secret, b"resumption", ticket_nonce
        )

    def verify_psk_binder(
        self, truncated_client_hello: bytes, binder_entry: bytes
    ) -> bool:
        # RFC8446 §4.2.11.2
        binder_finished_key = hkdf_expand_label(
            self.__hash_algo,
            self.binder_key,
            b"finished",
            b"",
            self.digest_size,
        )
        hmac = HMAC(self.__hash_algo, binder_finished_key)
        hmac.update(self.transcript.binder_digest(truncated_client_hello))
        return hmac.digest() == binder_entry

    def _write_log(self, label: TLSKeyLogFileLabel, secret: bytes):
        if self.__key_log:
            self.__key_log.write(label, secret)
