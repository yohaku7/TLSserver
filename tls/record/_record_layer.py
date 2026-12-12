from asyncio import StreamReader, StreamWriter
from dataclasses import dataclass, field

from crypto.hash import HashAlgorithm
from tls.alert import Alert
from tls.common import (AlertDescription, AlertLevel, CipherSuite,
                        CipherSuiteInfo, ContentType, PeerTLSAlertException,
                        TLSAlertException)
from tls.key_schedule import hkdf_expand_label

from ._key import (AES128GCMRecordKeyState, AES256GCMRecordKeyState,
                   PlainRecordKeyState, RecordKeyKind, RecordKeyState)
from ._record_structure import (TLSCiphertext, TLSInnerPlaintext, TLSRecord,
                                TLSRecordHeader)

__all__ = ["TLSRecordLayer"]


@dataclass
class HandshakeBuffer:
    _buffer: bytearray = field(default_factory=bytearray)

    def append(self, data: bytes) -> None:
        self._buffer.extend(data)

    def pop_handshake_message(self) -> bytes | None:
        if len(self._buffer) < 4:
            return None
        msg_len = int.from_bytes(self._buffer[1:4], "big")
        msg_len += 4
        if len(self._buffer) < msg_len:
            return None
        msg_bytes = bytes(self._buffer[:msg_len])
        del self._buffer[:msg_len]
        return msg_bytes


class TLSRecordLayer:
    def __init__(
        self,
        reader: StreamReader,
        writer: StreamWriter,
    ):
        self.__key: TLSRecordKeyPair = TLSRecordKeyPair()
        self.__reader = reader
        self.__writer = writer
        self.__hs_buffer = HandshakeBuffer()

    def set_cipher_suite(self, cipher_suite_info: CipherSuiteInfo):
        match cipher_suite_info.cipher_suite:
            case CipherSuite.TLS_AES_128_GCM_SHA256:
                factory = AES128GCMRecordKeyState
            case CipherSuite.TLS_AES_256_GCM_SHA384:
                factory = AES256GCMRecordKeyState
            case _:
                raise ValueError("unsupported cipher suite")
        self.__key = TLSRecordKeyPair(factory, cipher_suite_info.hash_algorithm)

    @property
    def key(self) -> "TLSRecordKeyPair":
        if not self.__key:
            raise RuntimeError("key not set")
        return self.__key

    # ----- Alert -----
    async def close(self):
        self.__writer.close()
        await self.__writer.wait_closed()

    async def send_alert_and_close(self, level: AlertLevel, desc: AlertDescription):
        data = self.make(Alert(level, desc).to_bytes(), ContentType.alert)
        self.__writer.write(data)
        await self.__writer.drain()
        self.__writer.close()
        await self.__writer.wait_closed()

    # ----- Record -----
    async def recv(self, *, skip_decode_err: bool = False) -> TLSRecord | None:
        while True:
            header = await self.__reader.readexactly(5)
            header = TLSRecordHeader.from_bytes(header)

            if self.key.recv_key.kind == RecordKeyKind.PLAINTEXT:
                if header.length > (1 << 14):
                    # refer: RFC9846 §5.1
                    # The length MUST NOT exceed 2^14 bytes. An endpoint that receives a record that
                    # exceeds this length MUST terminate the connection with a "record_overflow" alert.
                    raise TLSAlertException(AlertDescription.record_overflow)
            else:
                if header.length > ((1 << 14) + 256):
                    # refer: RFC9846 §5.2
                    # The length MUST NOT exceed 2^14 + 256 bytes. An endpoint that receives a record that
                    # exceeds this length MUST terminate the connection with a "record_overflow" alert.
                    raise TLSAlertException(AlertDescription.record_overflow)

            data = await self.__reader.readexactly(header.length)

            if header.content_type == ContentType.change_cipher_spec:
                # refer: RFC8446 §5
                # An implementation which receives any other change_cipher_spec value
                # or which receives a protected change_cipher_spec record MUST abort the handshake
                # with an "unexpected_message" alert.
                if data != b"\x01":
                    raise TLSAlertException(AlertDescription.unexpected_message)
                continue

            # refer: RFC9846 §5
            # Implementations MUST NOT send record types not defined in this document unless negotiated by
            # some extension. If a TLS implementation receives an unexpected record type, it MUST terminate
            # the connection with an "unexpected_message" alert.
            if self.__key.recv_key.kind == RecordKeyKind.PLAINTEXT:
                if header.content_type not in ContentType:
                    raise TLSAlertException(AlertDescription.unexpected_message)
                if header.content_type == ContentType.alert:
                    alert = Alert.from_bytes(data)
                    raise PeerTLSAlertException(alert.description, alert.level)
                return TLSRecord(header.content_type, data)

            # Record を復号する
            # opaque_type のチェックは（おそらく）必要ない
            decrypted, valid = self.__key.recv_key.decrypt(
                data,
                header.to_bytes(),
            )

            if not valid:
                if skip_decode_err:
                    return None
                # bad_record_mac を送信
                print(f"[{self.__key.recv_key.kind.name}] INVALID TAG!")
                raise TLSAlertException(AlertDescription.bad_record_mac)

            # refer: RFC9846 §5.4
            # The presence of padding does not change the overall record size limitations: the full encoded
            # TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets.
            # If the maximum fragment length is reduced -- as for example by the record_size_limit extension
            # from [RFC8449] -- then the reduced limit applies to the full plaintext,
            # including the content type and padding.
            if len(data) > ((1 << 14) + 1):
                raise TLSAlertException(AlertDescription.record_overflow)

            # refer: RFC9846 §5.4
            # Implementations MUST limit their scanning to the cleartext returned from the AEAD decryption.
            # If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate
            # the connection with an "unexpected_message" alert.
            if not any(decrypted):
                raise TLSAlertException(AlertDescription.unexpected_message)

            decrypted = TLSInnerPlaintext.from_bytes(decrypted)

            # refer: RFC9846 §5
            # Implementations MUST NOT send record types not defined in this document unless negotiated by
            # some extension. If a TLS implementation receives an unexpected record type, it MUST terminate
            # the connection with an "unexpected_message" alert.
            if decrypted.type not in ContentType:
                raise TLSAlertException(AlertDescription.unexpected_message)

            if decrypted.type == ContentType.alert:
                alert = Alert.from_bytes(decrypted.content)
                raise PeerTLSAlertException(alert.description, alert.level)

            # refer: RFC9846 §5.4
            # Implementations MUST NOT send Handshake and Alert records that have a zero-length
            # TLSInnerPlaintext.content; if such a message is received, the receiving implementation
            # MUST terminate the connection with an "unexpected_message" alert.
            if decrypted.type in (ContentType.alert, ContentType.handshake):
                if len(decrypted.content) == 0:
                    raise TLSAlertException(AlertDescription.unexpected_message)

            return TLSRecord(decrypted.type, decrypted.content)

    async def recv_handshake_message(
        self, *, skip_application_data: bool = False
    ) -> bytes:
        if (msg_bytes := self.__hs_buffer.pop_handshake_message()) is not None:
            return msg_bytes

        while True:
            record = await self.recv()
            if record is None:
                continue
            if record.content_type != ContentType.handshake:
                if (
                    skip_application_data
                    and record.content_type == ContentType.application_data
                ):
                    # application_data を破棄する
                    continue
                raise TLSAlertException(AlertDescription.unexpected_message)

            self.__hs_buffer.append(record.fragment)

            if (msg_bytes := self.__hs_buffer.pop_handshake_message()) is not None:
                return msg_bytes

    async def send(self, data: bytes, content_type: ContentType):
        self.__writer.write(self.make(data, content_type))
        await self.__writer.drain()

    def make(self, content: bytes, content_type: ContentType) -> bytes:
        if self.__key.send_key.kind == RecordKeyKind.PLAINTEXT:
            header = TLSRecordHeader(content_type, 0x0303, len(content)).to_bytes()
            content = header + content
            return content

        tls_inner_plaintext = TLSInnerPlaintext(content, content_type, b"").unparse()
        tls_ciphertext_header = TLSRecordHeader(
            ContentType.application_data, 0x0303, len(tls_inner_plaintext) + 16
        ).to_bytes()
        encrypted_record, tag = self.__key.send_key.encrypt(
            tls_inner_plaintext, tls_ciphertext_header
        )
        encrypted_record += tag
        tls_ciphertext = TLSCiphertext(
            ContentType.application_data,
            0x0303,
            len(encrypted_record),
            encrypted_record,
        ).to_bytes()
        return tls_ciphertext


class TLSRecordKeyPair:
    def __init__(
        self,
        key_factory: type[RecordKeyState] = PlainRecordKeyState,
        hash_algorithm: HashAlgorithm | None = None,
    ):
        self.__recv_key_state = key_factory(RecordKeyKind.PLAINTEXT)
        self.__send_key_state = key_factory(RecordKeyKind.PLAINTEXT)

        self.__key_factory = key_factory
        if hash_algorithm:
            self.__hash_algo: HashAlgorithm = hash_algorithm

    def __make_key(self, secret: bytes) -> tuple[bytes, bytes]:
        key = hkdf_expand_label(
            self.__hash_algo, secret, b"key", b"", self.__key_factory.key_length
        )
        iv = hkdf_expand_label(self.__hash_algo, secret, b"iv", b"", 12)

        return key, iv

    @property
    def recv_key(self):
        return self.__recv_key_state

    @property
    def send_key(self):
        return self.__send_key_state

    def install_recv_key(self, kind: RecordKeyKind, secret: bytes):
        key, iv = self.__make_key(secret)
        state = self.__key_factory(kind, secret, key, iv)
        self.__recv_key_state = state

    def install_send_key(self, kind: RecordKeyKind, secret: bytes):
        key, iv = self.__make_key(secret)
        state = self.__key_factory(kind, secret, key, iv)
        self.__send_key_state = state

    def update_recv_key(self):
        assert self.__recv_key_state.secret is not None
        secret = hkdf_expand_label(
            self.__hash_algo,
            self.__recv_key_state.secret,
            b"traffic upd",
            b"",
            self.__hash_algo.digest_size,
        )
        key, iv = self.__make_key(secret)
        self.__recv_key_state = self.__key_factory(
            self.__recv_key_state.kind, secret, key, iv
        )

    def update_send_key(self):
        assert self.__send_key_state.secret is not None
        secret = hkdf_expand_label(
            self.__hash_algo,
            self.__send_key_state.secret,
            b"traffic upd",
            b"",
            self.__hash_algo.digest_size,
        )
        key, iv = self.__make_key(secret)
        self.__send_key_state = self.__key_factory(
            self.__send_key_state.kind, secret, key, iv
        )
