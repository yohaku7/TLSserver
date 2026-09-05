# -*- coding: UTF-8 -*-
import asyncio
import hashlib
import secrets
from enum import Enum, auto
from typing import Any, NoReturn

from Crypto.Util.number import long_to_bytes
from cryptography.hazmat.primitives import hashes

from alert import Alert
from alert.alert import AlertDescription, AlertLevel
from common import (ContentType, ExtensionType, HandshakeType, NamedGroup,
                    SignatureScheme, ProtocolVersion)
from crypto import elliptic, SessionTicket
from crypto.elliptic import ECPrivateKey
from crypto.tls_key import TLSConnectionKey, HKDF, RecordKeyKind, KeySchedule, TLSCertificateManager
from crypto.x25519 import X25519
from extension.early_data import EarlyDataIndicationNewSessionTicket, EarlyDataIndicationEncryptedExtensions
from extension.extension_parser import ExtensionHeader, extensions
from extension.key_share import (KeyShareEntry,
                                 KeyShareServerHello, KeyShareHelloRetryRequest)
from extension.pre_shared_key import PreSharedKeyServerHello, PreSharedKeyClientHello
from extension.psk_key_exchange_modes import PskKeyExchangeMode
from extension.supported_versions import SupportedVersionsServerHello
from handshake import (CipherSuite, EncryptedExtensions, TLSKeyUpdate, KeyUpdateRequest)
from handshake.certificate import Certificate
from handshake.certificate_verify import CertificateVerify
from handshake.client_hello import TLSClientHello
from handshake.finished import Finished
from handshake.handshake import TLSHandshake
from handshake.new_session_ticket import NewSessionTicket
from handshake.server_hello import TLSServerHello
from reader import BytesReader
from record import TLSCiphertext
from record.tls_inner_plaintext import TLSInnerPlaintext
from record.tls_record import TLSRecordHeader, TLSRecord


class TLSAlert(Exception):
    pass


class TLSHandshakeHandler:
    def __init__(self):
        pass


class TLSServerConnectionState(Enum):
    # refer: RFC8446 Appendix A.2
    START = auto()
    RECVD_CH = auto()
    NEGOTIATED = auto()
    WAIT_EOED = auto()
    WAIT_FLIGHT2 = auto()
    WAIT_CERT = auto()
    WAIT_CV = auto()
    WAIT_FINISHED = auto()
    CONNECTED = auto()

    CLOSED = auto()


class TLSServerConnection:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session_ticket: SessionTicket, conn_id: int,
                 accept_early_data: bool):
        self.__key = TLSConnectionKey()
        self.__state = TLSServerConnectionState.START

        self.__reader = reader
        self.__writer = writer

        self.__session_ticket = session_ticket

        self.__id = conn_id

        self.__early_data_exist = False
        self.__hello_retry_requested = False

        self.__client_hello: TLSClientHello | None = None
        self.__raw_client_hello: bytes | None = None
        self.__server_hello: TLSServerHello | None = None
        self.__end_of_early_data: bytes | None = None

        self.__accept_early_data: bool = accept_early_data

        self.__x25519 = X25519()
        self.__schedule = KeySchedule()
        self.__cert = TLSCertificateManager("temp/key.pem", "temp/cert.pem")

    async def process(self):
        print(f"[#{self.__id}] Connected.")

        while self.__state != TLSServerConnectionState.NEGOTIATED:
            if self.__state == TLSServerConnectionState.RECVD_CH:
                await self._process_recvd_ch()
            elif self.__state == TLSServerConnectionState.START:
                await self._process_start()

        assert self.__state == TLSServerConnectionState.NEGOTIATED
        await self._process_negotiated()

        if self.__state == TLSServerConnectionState.WAIT_EOED:
            await self._process_wait_eoed()

        assert self.__state == TLSServerConnectionState.WAIT_FLIGHT2
        await self._process_wait_flight2()

        if self.__state == TLSServerConnectionState.WAIT_CERT:
            await self._process_wait_cert()

            assert self.__state == TLSServerConnectionState.WAIT_CV
            await self._process_wait_cv()

        assert self.__state == TLSServerConnectionState.WAIT_FINISHED
        await self._process_wait_finished()

        print(f"[#{self.__id}] Handshake Finished.")

        assert self.__state == TLSServerConnectionState.CONNECTED
        await self._process_connected()

        assert self.__state == TLSServerConnectionState.CLOSED
        self.__writer.close()

    async def _process_start(self):
        # Record の受信、検証
        record = await self._recv_record()
        if record.content_type != ContentType.handshake:
            await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        # Handshake の受信、検証
        self.__raw_client_hello = record.fragment
        handshake = TLSHandshake.from_bytes(record.fragment).validate().unwrap()
        if handshake.msg_type != HandshakeType.client_hello:
            await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        if self.__hello_retry_requested:
            # ClientHello2 を Transcript Hash に含める
            self.__schedule.transcript.update(handshake.to_bytes())

        client_hello = TLSClientHello.from_bytes(handshake.msg).validate().unwrap()
        self.__client_hello = client_hello
        self.__state = TLSServerConnectionState.RECVD_CH

    async def _process_recvd_ch(self):
        # パラメータを選択する
        # Cipher Suite
        if CipherSuite.TLS_AES_128_GCM_SHA256 not in self.__client_hello.cipher_suites:
            print(f"[#{self.__id}] TLS_AES_128_GCM_SHA256 not supported.")
            await self.__alert(AlertLevel.fatal, AlertDescription.illegal_parameter)

        # Extensions を見る
        server_ext = []

        client_ext = self._read_client_extensions(self.__client_hello.extensions)
        key_share = None
        pre_shared_key_ext: PreSharedKeyClientHello | None = None
        psk_key_exchange_mode: PskKeyExchangeMode | None = None

        for tag, value in client_ext:
            match tag:
                case ExtensionType.supported_versions:
                    if ProtocolVersion.TLS_1_3 not in value.version:
                        print(f"[#{self.__id}] TLS 1.3 Not Supported.")
                        # refer: RFC8446 Appendix. D.2.
                        # If the "supported_versions" extension is absent and the server only supports versions
                        # greater than ClientHello.legacy_version, the server MUST abort the handshake with a
                        # "protocol_version" alert.
                        await self.__alert(AlertLevel.fatal, AlertDescription.protocol_version)
                    server_ext.append(
                        ExtensionHeader(
                            ExtensionType.supported_versions,
                            SupportedVersionsServerHello(ProtocolVersion.TLS_1_3).unparse(),
                        ).unparse()
                    )
                case ExtensionType.psk_key_exchange_modes:
                    psk_key_exchange_mode = value.ke_modes
                    if value.ke_modes != PskKeyExchangeMode.psk_dhe_ke:
                        print(f"[#{self.__id}] Psk Key Exchange Mode Not Supported.")
                        await self.__alert(AlertLevel.fatal, AlertDescription.handshake_failure)
                case ExtensionType.signature_algorithms:
                    if SignatureScheme.ecdsa_secp256r1_sha256 not in value.supported_signature_algorithms:
                        print(f"[#{self.__id}] ECDSA Signature Algorithm Not Supported.")
                        await self.__alert(AlertLevel.fatal, AlertDescription.handshake_failure)
                case ExtensionType.key_share:
                    key_share = value
                case ExtensionType.supported_groups:
                    if NamedGroup.x25519 not in value.named_group_list:
                        print(f"[#{self.__id}] X25519 Not Supported.")
                        print(f"[#{self.__id}] Supported Groups: {value.named_group_list}")
                        await self.__alert(AlertLevel.fatal, AlertDescription.handshake_failure)
                case ExtensionType.pre_shared_key:
                    pre_shared_key_ext = value
                case ExtensionType.early_data:
                    self.__early_data_exist = True
                case ExtensionType.server_name:
                    print(f"[#{self.__id}] Server Name: {value.server_name_list}")
                case ExtensionType.encrypt_then_mac | ExtensionType.extended_master_secret \
                     | ExtensionType.ec_point_formats | ExtensionType.session_ticket | _:
                    # TLS 1.2 系、その他の Extension を無視する
                    continue

        # 鍵交換の流れ
        # 1. pre_shared_key が ClientHello で提供された場合：
        # +----- 1-a. PSK を確立する
        # +------+----- 1-b. （PSK が確立されない場合）フルハンドシェイクに移行する
        # 2. PskKeyExchangeModes が psk_dhe_ke の場合：
        # +----- 2-a. DH 鍵交換をする
        # +------+----- 2-b. （鍵交換されなかった場合）HelloRetryRequest を送信する

        # 1.
        if pre_shared_key_ext is not None:
            # ticket の検証と psk の復号
            psk, ticket_age_add = self.__session_ticket.decrypt_ticket(pre_shared_key_ext.identities[0].identity)

            # チケット年齢の検証。不可だった場合は 0-RTT を拒否する。
            age = pre_shared_key_ext.identities[0].obfuscated_ticket_age
            age %= 2 ** 32
            age -= ticket_age_add
            print(f"[#{self.__id}] Ticket Received. Ticket Age:", age)

            if age > 86400 * 1000:
                self.__accept_early_data = False
            else:
                # binder_key の導出
                self.__schedule.psk = psk
                self.__schedule.derive_binder_key()

                # binder 値の検証
                truncated = self.__raw_client_hello[:-pre_shared_key_ext.binder_truncate_length]
                binder = pre_shared_key_ext.binders[0].psk_binder_entry
                valid = self.__schedule.verify_psk_binder(truncated, binder)
                if not valid:
                    await self.__alert(AlertLevel.fatal, AlertDescription.illegal_parameter)

                server_ext.append(
                    ExtensionHeader(
                        ExtensionType.pre_shared_key,
                        PreSharedKeyServerHello(
                            selected_identity=0,
                        ).unparse()
                    ).unparse()
                )

        # 2-a.
        key_shared = False
        if psk_key_exchange_mode == PskKeyExchangeMode.psk_dhe_ke or key_share:
            for client_share in key_share.client_shares:
                if client_share.group == NamedGroup.x25519:
                    self.__schedule.exchange_key_x25519(client_share.key_exchange)
                    server_ext.append(
                        ExtensionHeader(
                            ExtensionType.key_share,
                            KeyShareServerHello(
                                server_share=KeyShareEntry(
                                    group=NamedGroup.x25519,
                                    key_exchange=self.__schedule.x25519.public_key.encode(),
                                )
                            ).unparse()
                        ).unparse()
                    )
                    key_shared = True

        # 2-b.
        if not key_shared:
            server_ext.append(
                ExtensionHeader(
                    ExtensionType.key_share,
                    KeyShareHelloRetryRequest(
                        selected_group=NamedGroup.x25519,
                    ).unparse()
                ).unparse()
            )
            print(server_ext)
            server_ext = b"".join(server_ext)
            hello_retry_req = TLSServerHello(
                0x0303,
                bytes.fromhex("CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91 C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C"),
                self.__client_hello.legacy_session_id,
                cipher_suite=CipherSuite.TLS_AES_128_GCM_SHA256,
                legacy_compression_method=0,
                extensions=server_ext,
            ).to_bytes()
            handshake = TLSHandshake(HandshakeType.server_hello, len(hello_retry_req), hello_retry_req).to_bytes()

            # Transcript Hash に ClientHello1 (Message Hash) を含める
            msg_hash = self.make_message_hash(TLSHandshake(
                HandshakeType.client_hello,
                len(self.__client_hello.to_bytes()),
                self.__client_hello.to_bytes(),
            ).to_bytes())
            self.__schedule.transcript.update(msg_hash)

            # Transcript Hash に HelloRetryRequest を含める
            self.__schedule.transcript.update(handshake)
            self.__hello_retry_requested = True
            await self.send_record(handshake, ContentType.handshake)
            self.__state = TLSServerConnectionState.START
            return

        # Transcript Hash に ClientHello1 を含める
        self.__schedule.transcript.update(self.__raw_client_hello)
        # early 鍵の導出
        self.__schedule.derive_early_secrets()

        # ServerHello を準備する
        server_ext = b"".join(server_ext)

        server_hello = TLSServerHello(
            0x0303,
            secrets.token_bytes(32),
            self.__client_hello.legacy_session_id,
            cipher_suite=CipherSuite.TLS_AES_128_GCM_SHA256,
            legacy_compression_method=0,
            extensions=server_ext,
        )
        self.__server_hello = server_hello
        self.__state = TLSServerConnectionState.NEGOTIATED

    async def _process_negotiated(self):
        # Server Hello の送信
        data = self.__server_hello.to_bytes()
        handshake = TLSHandshake(HandshakeType.server_hello, len(data), data)
        await self.send_record(handshake.to_bytes(), ContentType.handshake)

        # Handshake 鍵の導出
        self.__schedule.transcript.update(handshake.to_bytes())
        self.__schedule.derive_handshake_secrets(self.__x25519.public_key.encode())

        self.__key.install_send_key(RecordKeyKind.HANDSHAKE, self.__schedule.server_handshake_traffic_secret)

        # Encrypted Extensions の送信
        if self.__early_data_exist and self.__accept_early_data:
            enc_ext = [
                ExtensionHeader(
                    ExtensionType.early_data,
                    EarlyDataIndicationEncryptedExtensions().unparse(),
                )
            ]
        else:
            enc_ext = []
        ee = EncryptedExtensions(enc_ext).unparse()
        handshake = TLSHandshake(HandshakeType.encrypted_extensions, len(ee), ee).to_bytes()

        self.__schedule.transcript.update(handshake)
        await self.send_record(handshake, ContentType.handshake)

        data = b""
        if not self.__schedule.psk:
            # make certificate
            certificate = self.make_certificate()
            data += certificate

            # make certificate_verify
            cv = self.make_certificate_verify()
            data += cv

        # make finished
        finished = self.make_finished()
        data += finished

        self.__writer.write(data)
        await self.__writer.drain()

        # application 鍵の導出
        self.__schedule.derive_application_secrets()

        self.__key.install_send_key(RecordKeyKind.APPLICATION)

        # 0-RTT の分岐
        if self.__early_data_exist and self.__accept_early_data:
            self.__state = TLSServerConnectionState.WAIT_EOED
        else:
            self.__state = TLSServerConnectionState.WAIT_FLIGHT2

    async def _process_wait_eoed(self):
        self.__schedule.derive_early_secrets()
        self.__key.install_recv_key(RecordKeyKind.EARLY, self.__schedule.early_secret)

        print(self.__key.recv_key)

        # EndOfEarlyData を受信するまで Early Data を受信する
        while True:
            pln = await self._recv_record()

            if pln.content_type == ContentType.application_data:
                print(f"[#{self.__id}] Early Data Received: {pln.fragment.decode()}")
            elif pln.content_type == ContentType.handshake:
                handshake = TLSHandshake.from_bytes(pln.fragment).validate().unwrap()
                if handshake.msg_type == HandshakeType.end_of_early_data:
                    self.__schedule.transcript.update(handshake.to_bytes())
                    print(f"[#{self.__id}] Early Data End.")
                    break
            else:
                await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        self.__state = TLSServerConnectionState.WAIT_FLIGHT2

    async def _process_wait_flight2(self):
        self.__key.install_recv_key(RecordKeyKind.HANDSHAKE)

        # クライアントに認証を求めない
        self.__state = TLSServerConnectionState.WAIT_FINISHED

    async def _process_wait_cert(self):
        raise NotImplementedError

    async def _process_wait_cv(self):
        raise NotImplementedError

    def _read_client_extensions(self, data: bytes) -> list[tuple[ExtensionType, Any]]:
        ext = []
        br = BytesReader(data)
        while br.rest_length > 0:
            tag = br.read_byte(2, "int")
            length = br.read_byte(2, "int")
            value = br.read_byte(length, "raw")

            if tag not in extensions.keys() or tag not in ExtensionType:
                # 理解できない拡張を無視する
                continue

            value = extensions[tag].from_bytes(value, **{"handshake_type": HandshakeType.client_hello})
            ext.append((ExtensionType(tag), value))
        return ext

    async def _process_wait_finished(self):
        # Client Finished を受信する
        if self.__early_data_exist and not self.__accept_early_data:
            while True:
                record = await self._recv_record(skip_decode_err=True)
                if record:
                    break
        else:
            record = await self._recv_record()

        handshake = TLSHandshake.from_bytes(record.fragment)
        self.check_client_finished(handshake.msg)

        # resumption 鍵の導出
        self.__schedule.transcript.update(handshake.to_bytes())
        self.__schedule.derive_resumption_secret()

        self.__key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)

        self.__state = TLSServerConnectionState.CONNECTED

    async def _process_connected(self):
        # Session Ticket の発行
        await self.send_new_session_ticket()

        waiting_key_upd_res = False
        pending_key_upd = False

        # Application Data, Key Update を受信する
        while True:
            if pending_key_upd:
                key_upd = TLSKeyUpdate(KeyUpdateRequest.update_not_requested).to_bytes()
                handshake = TLSHandshake(HandshakeType.key_update, len(key_upd), key_upd).to_bytes()
                await self.send_record(handshake, ContentType.handshake)
                self.__schedule.update_application_secrets("server")
                self.__key.install_send_key(RecordKeyKind.APPLICATION, self.__schedule.server_application_traffic_secret)
                pending_key_upd = False

            pln = await self._recv_record()

            if pln.content_type == ContentType.alert:
                alert = Alert.from_bytes(pln.fragment)
                if alert.description == AlertDescription.close_notify:
                    print(f"[#{self.__id}] Close Connection.")
                    self.__state = TLSServerConnectionState.CLOSED
                    return
            elif pln.content_type == ContentType.application_data:
                print(f"[#{self.__id}] Received: {pln.fragment}")
            elif pln.content_type == ContentType.handshake:
                handshake = TLSHandshake.from_bytes(pln.fragment).validate().unwrap()

                if handshake.msg_type != HandshakeType.key_update:
                    await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)

                key_upd = TLSKeyUpdate.from_bytes(handshake.msg).validate().unwrap()

                if waiting_key_upd_res:
                    waiting_key_upd_res = False
                    if key_upd.request_update == KeyUpdateRequest.update_not_requested:
                        self.__schedule.update_application_secrets("client")
                        self.__key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                    else:
                        await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)
                else:
                    if key_upd.request_update == KeyUpdateRequest.update_not_requested:
                        self.__schedule.update_application_secrets("client")
                        self.__key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                    else:
                        self.__schedule.update_application_secrets("client")
                        self.__key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                        pending_key_upd = True
            else:
                await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)

    # ----- Alert -----
    async def __alert(self, level: AlertLevel, desc: AlertDescription):
        alert = Alert(level, desc).unparse()
        await self.__error(self.construct_record(alert, ContentType.alert))

    async def __error(self, data: bytes) -> NoReturn:
        self.__writer.write(data)
        await self.__writer.drain()
        self.__writer.close()
        await self.__writer.wait_closed()
        raise TLSAlert()

    # ----- Record -----
    async def _recv_record(self, *, skip_decode_err: bool = False) -> TLSRecord | None:
        while True:
            header = await self.__reader.readexactly(5)
            header = TLSRecordHeader.from_bytes(header).validate().unwrap()
            data = await self.__reader.readexactly(header.length)

            if header.content_type == ContentType.change_cipher_spec:
                # refer: RFC8446 §5
                # An implementation which receives any other change_cipher_spec value
                # or which receives a protected change_cipher_spec record MUST abort the handshake
                # with an "unexpected_message" alert.
                if data != b"\x01":
                    await self.__alert(AlertLevel.fatal, AlertDescription.unexpected_message)
                continue

            if self.__key.recv_key.kind == RecordKeyKind.PLAINTEXT:
                return TLSRecord(header.content_type, data)

            # Record を復号する
            # opaque_type のチェックは（おそらく）必要ない
            decrypted, valid = self.__key.decrypt(
                data,
                header.to_bytes(),
                "recv",
            )

            if not valid:
                if skip_decode_err:
                    return None
                # alert を送信
                print(f"[{self.__key.recv_key.kind.name}] INVALID TAG!")
                await self.__alert(AlertLevel.fatal, AlertDescription.bad_record_mac)

            decrypted = TLSInnerPlaintext.from_bytes(decrypted)
            return TLSRecord(decrypted.type, decrypted.content)

    def make_certificate(self) -> bytes:
        certificate = Certificate.make(self.__cert.cert, []).unparse()
        handshake = TLSHandshake(HandshakeType.certificate, len(certificate), certificate).to_bytes()
        self.__schedule.transcript.update(handshake)
        return self.construct_record(handshake, ContentType.handshake)

    def make_certificate_verify(self) -> bytes:
        algorithm = SignatureScheme.ecdsa_secp256r1_sha256
        signature_content = (  # refer: RFC8446 §4.4.3
            b"\x20" * 64 +
            b"TLS 1.3, server CertificateVerify" +
            b"\x00" +
            self.__schedule.transcript.digest()
        )
        signature_content = hashlib.sha256(signature_content).digest()

        cv = CertificateVerify(algorithm, self.__cert.sign(signature_content)).unparse()
        handshake = TLSHandshake(HandshakeType.certificate_verify, len(cv), cv).to_bytes()
        self.__schedule.transcript.update(handshake)
        return self.construct_record(handshake, ContentType.handshake)

    def make_finished(self):
        verify_data = HKDF.HMAC(self.__schedule.derive_finished_key("server"), self.__schedule.transcript.digest())
        finished = Finished(verify_data).unparse()
        handshake = TLSHandshake(HandshakeType.finished, len(finished), finished).to_bytes()
        self.__schedule.transcript.update(handshake)
        return self.construct_record(handshake, ContentType.handshake)

    def make_message_hash(self, client_hello: bytes):
        hash = hashes.Hash(hashes.SHA256())
        hash.update(client_hello)
        hash = hash.finalize()
        return b"".join([
            int.to_bytes(HandshakeType.message_hash, 1),
            b"\x00\x00",
            int.to_bytes(32, 1),
            hash,
        ])

    def check_client_finished(self, verify_data: bytes):
        if len(verify_data) != 32:
            self.__alert(AlertLevel.fatal, AlertDescription.decrypt_error)

        finished_key = self.__schedule.derive_finished_key("client")
        actual_verify_data = HKDF.HMAC(finished_key, self.__schedule.transcript.digest())

        if actual_verify_data != verify_data:
            self.__alert(AlertLevel.fatal, AlertDescription.decrypt_error)

    async def send_record(self, data: bytes, content_type: ContentType):
        self.__writer.write(self.construct_record(data, content_type))
        await self.__writer.drain()

    def construct_record(self, content: bytes, content_type: ContentType) -> bytes:
        if self.__key.send_key.kind == RecordKeyKind.PLAINTEXT:
            header = TLSRecordHeader(content_type, 0x0303, len(content)).to_bytes()
            content = header + content
            return content

        tls_inner_plaintext = TLSInnerPlaintext(content, content_type, b"").unparse()
        tls_ciphertext_header = TLSRecordHeader(ContentType.application_data,
                                                0x0303,
                                                len(tls_inner_plaintext) + 16).to_bytes()
        encrypted_record, tag = self.__key.encrypt(tls_inner_plaintext,
                                                   tls_ciphertext_header,
                                                              "send")
        encrypted_record += tag
        tls_ciphertext = TLSCiphertext(ContentType.application_data,
                                       0x0303,
                                       len(encrypted_record),
                                       encrypted_record).unparse()
        return tls_ciphertext

    async def send_new_session_ticket(self):
        ticket_nonce = long_to_bytes(secrets.randbits(32))
        ticket_age_add = secrets.randbits(32)
        psk = self.__schedule.derive_psk(ticket_nonce)
        ticket = self.__session_ticket.create_ticket(ticket_age_add, psk)
        nst = NewSessionTicket(
            86400,
            ticket_age_add,
            ticket_nonce,
            ticket,
            [
                ExtensionHeader(
                    ExtensionType.early_data,
                    EarlyDataIndicationNewSessionTicket(
                        max_early_data_size=4096,
                    ).unparse(),
                )
            ],
        ).unparse()

        handshake = TLSHandshake(HandshakeType.new_session_ticket, len(nst), nst).to_bytes()
        await self.send_record(handshake, ContentType.handshake)


async def handle_client(reader: asyncio.StreamReader,
                        writer: asyncio.StreamWriter,
                        session_ticket: SessionTicket,
                        id: int):
    conn = TLSServerConnection(reader, writer, session_ticket, id, True)

    try:
        await conn.process()
    except TLSAlert:
        pass
    except asyncio.IncompleteReadError as e:
        print("IncompleteReadError")
        print("expected =", e.expected)
        print("received =", len(e.partial))
        print("partial  =", e.partial.hex())
        print(f"[#{id}] Client disconnected")
    except Exception as e:
        raise e
    finally:
        if not writer.is_closing():
            writer.close()
            await writer.wait_closed()


async def main():
    session_ticket = SessionTicket()
    conn_id = 0

    def handle(reader, writer):
        nonlocal conn_id
        conn_id += 1
        return handle_client(reader, writer, session_ticket, conn_id)

    server = await asyncio.start_server(
        handle,
        "localhost",
        4433,
    )
    print("Listening on localhost:4433")

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
