# -*- coding: UTF-8 -*-
import asyncio
import hashlib
import secrets
from asyncio import StreamReader, StreamWriter
from dataclasses import dataclass
from enum import Enum, auto
from pprint import pprint

from cryptography.hazmat.primitives import hashes

from alert import Alert
from alert.alert import AlertDescription, AlertLevel
from common import (ContentType, ExtensionType, HandshakeType, NamedGroup,
                    SignatureScheme, ProtocolVersion)
from crypto import SessionTicket
from crypto.tls_key import TLSConnectionKey, HKDF, RecordKeyKind, KeySchedule, TLSCertificateManager
from extension.cookie import Cookie
from extension.early_data import EarlyDataIndicationNewSessionTicket, EarlyDataIndicationEncryptedExtensions
from extension.key_share import (KeyShareEntry,
                                 KeyShareServerHello, KeyShareHelloRetryRequest, KeyShareClientHello)
from extension.pre_shared_key import PreSharedKeyServerHello, PreSharedKeyClientHello
from extension.psk_key_exchange_modes import PskKeyExchangeMode
from extension.supported_versions import SupportedVersionsServerHello
from handshake import (CipherSuite, EncryptedExtensions, TLSKeyUpdate, KeyUpdateRequest, CipherSuiteInfo)
from handshake.certificate import Certificate
from handshake.certificate_verify import CertificateVerify
from handshake.client_hello import TLSClientHello
from handshake.client_hello_info import TLSClientHelloInfo
from handshake.finished import Finished
from handshake.handshake import TLSHandshake
from handshake.new_session_ticket import NewSessionTicket
from handshake.server_hello import TLSServerHello
from reader import BytesReader
from reader.struct import TLSExtension
from record import TLSCiphertext
from record.tls_inner_plaintext import TLSInnerPlaintext
from record.tls_record import TLSRecordHeader, TLSRecord


class TLSAlert(Exception):
    pass


class TLSRecordLayer:
    def __init__(self, reader: StreamReader, writer: StreamWriter):
        self.__key = TLSConnectionKey()
        self.__reader = reader
        self.__writer = writer

    @property
    def key(self):
        return self.__key

    # ----- Alert -----
    async def alert(self, level: AlertLevel, desc: AlertDescription) -> TLSAlert:
        alert = Alert(level, desc).to_bytes()
        await self.__send_alert_and_close(self.make(alert, ContentType.alert))
        return TLSAlert()

    async def fatal(self, desc: AlertDescription) -> TLSAlert:
        return await self.alert(AlertLevel.fatal, desc)

    async def __send_alert_and_close(self, data: bytes):
        self.__writer.write(data)
        await self.__writer.drain()
        self.__writer.close()
        await self.__writer.wait_closed()

    # ----- Record -----
    async def recv(self, *, skip_decode_err: bool = False) -> TLSRecord | None:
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
                    raise await self.alert(AlertLevel.fatal, AlertDescription.unexpected_message)
                continue

            if self.__key.recv_key.kind == RecordKeyKind.PLAINTEXT:
                if header.content_type == ContentType.alert:
                    raise TLSAlert()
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
                raise await self.alert(AlertLevel.fatal, AlertDescription.bad_record_mac)

            # refer: RFC9846 §5.4
            # Implementations MUST limit their scanning to the cleartext returned from the AEAD decryption.
            # If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate
            # the connection with an "unexpected_message" alert.
            if not any(decrypted):
                raise await self.fatal(AlertDescription.unexpected_message)

            decrypted = TLSInnerPlaintext.from_bytes(decrypted)

            if decrypted.type == ContentType.alert:
                alert = Alert.from_bytes(decrypted.content)
                if alert.description == AlertDescription.close_notify:
                    raise await self.alert(AlertLevel.warning, AlertDescription.close_notify)
                raise TLSAlert()

            # refer: RFC9846 §5.4
            # Implementations MUST NOT send Handshake and Alert records that have a zero-length
            # TLSInnerPlaintext.content; if such a message is received, the receiving implementation
            # MUST terminate the connection with an "unexpected_message" alert.
            if decrypted.type in (ContentType.alert, ContentType.handshake):
                if len(decrypted.content) == 0:
                    raise await self.fatal(AlertDescription.unexpected_message)

            return TLSRecord(decrypted.type, decrypted.content)

    async def send(self, data: bytes, content_type: ContentType):
        self.__writer.write(self.make(data, content_type))
        await self.__writer.drain()

    def make(self, content: bytes, content_type: ContentType) -> bytes:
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
                                       encrypted_record).to_bytes()
        return tls_ciphertext


class TLSHandshakeHandler:
    @dataclass
    class NegotiatedInfo:
        __cipher_suite: CipherSuiteInfo | None = None
        __protocol_version: ProtocolVersion | None = None
        __named_group: NamedGroup | None = None
        __accept_early_data: bool | None = None
        __signature_algorithm: SignatureScheme | None = None

        @property
        def cipher_suite(self):
            if not self.__cipher_suite:
                raise RuntimeError("cipher_suite not negotiated")
            return self.__cipher_suite

        @cipher_suite.setter
        def cipher_suite(self, value: CipherSuiteInfo):
            self.__cipher_suite = value

        @property
        def protocol_version(self):
            if not self.__protocol_version:
                raise RuntimeError("protocol_version not negotiated")
            return self.__protocol_version

        @protocol_version.setter
        def protocol_version(self, value: ProtocolVersion):
            self.__protocol_version = value

        @property
        def named_group(self):
            if not self.__named_group:
                raise RuntimeError("named_group not negotiated")
            return self.__named_group

        @named_group.setter
        def named_group(self, value: NamedGroup):
            self.__named_group = value

        @property
        def signature_algorithm(self):
            if not self.__signature_algorithm:
                raise RuntimeError("signature_algorithm not negotiated")
            return self.__signature_algorithm

        @signature_algorithm.setter
        def signature_algorithm(self, value: SignatureScheme):
            self.__signature_algorithm = value


    SUPPORTED_CIPHER_SUITES = (
        CipherSuiteInfo(
            CipherSuite.TLS_AES_128_GCM_SHA256,
            hashes.SHA256(),
        ),
    )
    SUPPORTED_PROTOCOL_VERSION = (
        ProtocolVersion.TLS_1_3,
    )
    SUPPORTED_NAMED_GROUP = (
        NamedGroup.x25519,
    )
    SUPPORTED_SIGNATURE_SCHEME = (
        SignatureScheme.ecdsa_secp256r1_sha256,
    )
    SUPPORTED_PSK_KEY_EXCHANGE_MODES = (
        PskKeyExchangeMode.psk_dhe_ke,
        PskKeyExchangeMode.psk_ke,
    )

    def __init__(self,
                 record_layer: TLSRecordLayer,
                 key_schedule: KeySchedule,
                 session_ticket: SessionTicket,
                 certificate: TLSCertificateManager,
                 accept_early_data: bool):
        self.__state = TLSHandshakeState.START

        self.__raw_client_hello: bytes | None = None
        self.__server_hello: TLSServerHello | None = None
        self.__end_of_early_data: bytes | None = None
        self.__hrr: bytes | None = None

        self.__info = TLSHandshakeHandler.NegotiatedInfo()

        self.__ticket = session_ticket
        self.__cert = certificate
        self.__record = record_layer
        self.__schedule = key_schedule
        self.__accept_early_data = accept_early_data

    @property
    def negotiated_info(self) -> NegotiatedInfo:
        return self.__info

    async def run(self):
        ch = await self._process_start()
        while self.__state != TLSHandshakeState.NEGOTIATED:
            if self.__state == TLSHandshakeState.RECVD_CH:
                await self._process_recvd_ch(ch)
            elif self.__state == TLSHandshakeState.START:
                ch = await self._process_start()

        assert self.__state == TLSHandshakeState.NEGOTIATED
        await self._process_negotiated(ch)

        if self.__state == TLSHandshakeState.WAIT_EOED:
            await self._process_wait_eoed()

        assert self.__state == TLSHandshakeState.WAIT_FLIGHT2
        await self._process_wait_flight2()

        if self.__state == TLSHandshakeState.WAIT_CERT:
            await self._process_wait_cert()

            assert self.__state == TLSHandshakeState.WAIT_CV
            await self._process_wait_cv()

        assert self.__state == TLSHandshakeState.WAIT_FINISHED
        await self._process_wait_finished(ch)

        assert self.__state == TLSHandshakeState.CONNECTED

    # Negotiate
    async def negotiate_cipher_suite(self, offered: list[CipherSuite | int]) -> CipherSuiteInfo:
        for supported in TLSHandshakeHandler.SUPPORTED_CIPHER_SUITES:
            if supported.cipher_suite in offered:
                return supported
        raise await self.__record.fatal(AlertDescription.handshake_failure)

    async def negotiate_protocol_version(self, offered: list[ProtocolVersion | int]) -> ProtocolVersion:
        for supported in TLSHandshakeHandler.SUPPORTED_PROTOCOL_VERSION:
            if supported in offered:
                return supported
        # refer: RFC8446 Appendix. D.2
        # If the "supported_versions" extension is absent and the server only supports versions
        # greater than ClientHello.legacy_version, the server MUST abort the handshake with a
        # "protocol_version" alert.
        raise await self.__record.fatal(AlertDescription.protocol_version)

    async def negotiate_named_group(self, offered: list[NamedGroup | int]) -> NamedGroup:
        for supported in TLSHandshakeHandler.SUPPORTED_NAMED_GROUP:
            if supported in offered:
                return supported
        raise await self.__record.fatal(AlertDescription.handshake_failure)

    async def negotiate_signature_algorithm(self, offered: list[SignatureScheme | int]) -> SignatureScheme:
        for supported in TLSHandshakeHandler.SUPPORTED_SIGNATURE_SCHEME:
            if supported in offered:
                return supported
        raise await self.__record.fatal(AlertDescription.handshake_failure)

    async def negotiate_psk_ke_mode(self, offered: list[PskKeyExchangeMode | int]) -> PskKeyExchangeMode:
        for supported in TLSHandshakeHandler.SUPPORTED_PSK_KEY_EXCHANGE_MODES:
            if supported in offered:
                return supported
        raise await self.__record.fatal(AlertDescription.handshake_failure)

    async def negotiate_psk(self, pre_shared_key: PreSharedKeyClientHello) -> PreSharedKeyServerHello | None:
        # psk の復号
        psk, ticket_age_add = self.__ticket.decrypt_ticket(pre_shared_key.identities[0].identity)

        # チケット年齢の検証。不可だった場合は 0-RTT を拒否する。
        age = pre_shared_key.identities[0].obfuscated_ticket_age
        age %= 2 ** 32
        age -= ticket_age_add
        if age > 86400 * 1000:
            return None

        # binder_key の導出
        self.__schedule.psk = psk
        self.__schedule.derive_binder_key()

        # binder 値の検証
        truncated = self.__raw_client_hello[:-pre_shared_key.binder_truncate_length]
        binder = pre_shared_key.binders[0].psk_binder_entry
        valid = self.__schedule.verify_psk_binder(truncated, binder)
        if not valid:
            raise await self.__record.alert(AlertLevel.fatal, AlertDescription.illegal_parameter)

        return PreSharedKeyServerHello(selected_identity=0)

    async def negotiate_key_share(self,
                                  key_share: KeyShareClientHello,
                                  named_group: NamedGroup) -> KeyShareServerHello | None:
        for client_share in key_share.client_shares:
            if client_share.group == named_group:
                # TODO: X25519 決め打ちなのを直す
                self.__schedule.exchange_key_x25519(client_share.key_exchange)
                return KeyShareServerHello(
                    server_share=KeyShareEntry(
                        named_group,
                        self.__schedule.x25519.public_key.encode(),
                    )
                )
        return None

    async def negotiate(self, ch: TLSClientHelloInfo) -> TLSServerHello:
        self.__info.cipher_suite = await self.negotiate_cipher_suite(ch.cipher_suites)

        # refer: RFC9846 §9.2
        server_ext = []
        missing_ext = False

        # TLS1.3 しか対応していないので、このような処理にする
        if not ch.supported_versions:
            # refer: RFC8446 Appendix. D.2
            raise await self.__record.fatal(AlertDescription.protocol_version)
        self.__info.protocol_version = await self.negotiate_protocol_version(ch.supported_versions)
        server_ext.append(
            SupportedVersionsServerHello(self.__info.protocol_version).to_bytes(),
        )

        # * If not containing a "pre_shared_key" extension,
        #   it MUST contain both a "signature_algorithms" extension and a "supported_groups" extension.
        if not ch.pre_shared_key:
            if (not ch.signature_algorithms) or (not ch.supported_groups):
                missing_ext = True

        # * If containing a "supported_groups" extension,
        #   it MUST also contain a "key_share" extension, and vice versa.
        #   An empty KeyShare.client_shares list is permitted.
        if (ch.supported_groups is not None) ^ (ch.key_share is not None):
            missing_ext = True

        if missing_ext:
            raise await self.__record.fatal(AlertDescription.missing_extension)

        # PSK が確立できるならば確立する

        # * "pre_shared_key" is REQUIRED for PSK key agreement.
        # * "psk_key_exchange_modes" is REQUIRED for PSK key agreement.
        if ch.pre_shared_key and ch.psk_key_exchange_modes:
            psk_key_exchange_mode = await self.negotiate_psk_ke_mode(ch.psk_key_exchange_modes)
            psk_ext = await self.negotiate_psk(ch.pre_shared_key)
            if psk_ext:
                # PSK を確立した
                server_ext.append(
                    psk_ext.to_bytes(),
                )
                dhe_needed = psk_key_exchange_mode == PskKeyExchangeMode.psk_dhe_ke
            else:
                # PSK を確立しない場合、通常の Handshake に移行する
                dhe_needed = True
        elif ch.pre_shared_key:
            # refer: RFC9846 §4.3.9
            # If clients offer "pre_shared_key" without a "psk_key_exchange_modes" extension,
            # servers MUST abort the handshake.
            raise await self.__record.fatal(AlertDescription.missing_extension)
        else:
            dhe_needed = True

        # (EC)DHE が不要な場合は、ServerHello を送信する
        if not dhe_needed:
            return TLSServerHello(
                0x0303,
                secrets.token_bytes(32),
                ch.legacy_session_id,
                self.__info.cipher_suite.cipher_suite,
                0,
                b"".join(server_ext),
            )

        # refer: RFC9846 §4.3.3
        # If a server is authenticating via a certificate and the client has not sent
        # a "signature_algorithms" extension, then the server MUST abort the handshake
        # with a "missing_extension" alert (see Section 9.2).
        if not ch.signature_algorithms:
            raise await self.__record.fatal(AlertDescription.missing_extension)
        self.__info.signature_algorithm = await self.negotiate_signature_algorithm(ch.signature_algorithms)

        # (EC)DHE を行う
        if not ch.supported_groups:
            raise await self.__record.fatal(AlertDescription.missing_extension)
        assert ch.key_share is not None  # この前にチェックされているはずなので、Alert を送信するものではない

        self.__info.named_group = await self.negotiate_named_group(ch.supported_groups)
        key_share_ext = await self.negotiate_key_share(ch.key_share, self.__info.named_group)
        if key_share_ext:
            # (EC)DHE を行った
            server_ext.append(
                key_share_ext.to_bytes(),
            )
        else:
            # (EC)DHE されなかった場合、HRR を送信する
            # psk が確立されていたときは削除
            if len(server_ext) > 1:
                server_ext.pop()
            # Cookie の追加
            server_ext.append(
                Cookie(
                    self.__schedule.transcript.create_cookie(self.__raw_client_hello)
                ).to_bytes(),
            )

            server_ext.append(
                KeyShareHelloRetryRequest(
                    self.__info.named_group,
                ).to_bytes(),
            )

            return self.make_hrr(ch.legacy_session_id, b"".join(server_ext))

        return TLSServerHello(
            0x0303,
            secrets.token_bytes(32),
            ch.legacy_session_id,
            self.__info.cipher_suite.cipher_suite,
            0,
            b"".join(server_ext),
        )

    # Process
    async def _process_start(self) -> TLSClientHelloInfo:
        # Record の受信、検証
        if self.__hrr is not None:
            while True:
                record = await self.__record.recv()
                if record.content_type == ContentType.application_data:
                    continue
                elif record.content_type == ContentType.handshake:
                    break
                else:
                    raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)
        else:
            record = await self.__record.recv()
            if record.content_type != ContentType.handshake:
                raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        # Handshake の受信、検証
        self.__raw_client_hello = record.fragment
        handshake = TLSHandshake.from_bytes(record.fragment).validate().unwrap()
        if handshake.msg_type != HandshakeType.client_hello:
            raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        client_hello = TLSClientHello.from_bytes(handshake.msg).validate().unwrap()
        ch_info = self._parse_client_hello(client_hello)

        # Transcript Hash に MessageHash(ClientHello1) と HelloRetryRequest を含める
        if ch_info.cookie is not None:
            self.__schedule.transcript.reset_with_cookie(ch_info.cookie.cookie)
            self.__schedule.transcript.update(self.__hrr)

        self.__state = TLSHandshakeState.RECVD_CH

        return ch_info

    async def _process_recvd_ch(self, info: TLSClientHelloInfo):
        server_hello = await self.negotiate(info)

        # Transcript Hash に ClientHello1 or ClientHello2 を含める
        self.__schedule.transcript.update(self.__raw_client_hello)
        # early 鍵の導出
        self.__schedule.derive_early_secrets()

        data = server_hello.to_bytes()
        handshake = TLSHandshake(HandshakeType.server_hello, len(data), data).to_bytes()
        await self.__record.send(handshake, ContentType.handshake)

        if server_hello.is_hello_retry_request:
            self.__hrr = handshake
            self.__state = TLSHandshakeState.START
        else:
            self.__schedule.transcript.update(handshake)
            self.__state = TLSHandshakeState.NEGOTIATED

    async def _process_negotiated(self, info: TLSClientHelloInfo):
        # Handshake 鍵の導出
        self.__schedule.derive_handshake_secrets(self.__schedule.x25519_shared_key)

        self.__record.key.install_send_key(RecordKeyKind.HANDSHAKE, self.__schedule.server_handshake_traffic_secret)

        # Encrypted Extensions の送信
        if info.early_data_exist and self.__accept_early_data:
            enc_ext = [
                EarlyDataIndicationEncryptedExtensions().to_bytes(),
            ]
        else:
            enc_ext = []
        ee = EncryptedExtensions(b"".join(enc_ext)).to_bytes()
        handshake = TLSHandshake(HandshakeType.encrypted_extensions, len(ee), ee).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

        # (Certificate、CertificateVerify)、Finished の送信
        if not self.__schedule.negotiated_psk:
            await self.send_certificate()
            await self.send_certificate_verify()
        await self.send_finished()

        # application 鍵の導出
        self.__schedule.derive_application_secrets()
        self.__record.key.install_send_key(RecordKeyKind.APPLICATION, self.__schedule.server_application_traffic_secret)

        # 0-RTT の分岐
        if info.early_data_exist and self.__accept_early_data:
            self.__state = TLSHandshakeState.WAIT_EOED
        else:
            self.__state = TLSHandshakeState.WAIT_FLIGHT2

    async def _process_wait_eoed(self):
        self.__record.key.install_recv_key(RecordKeyKind.EARLY, self.__schedule.client_early_traffic_secret)

        # EndOfEarlyData を受信するまで Early Data を受信する
        while True:
            pln = await self.__record.recv()

            if pln.content_type == ContentType.application_data:
                content = pln.fragment.decode()
                print(f"Early_data: {content.encode()}")
            elif pln.content_type == ContentType.handshake:
                handshake = TLSHandshake.from_bytes(pln.fragment).validate().unwrap()
                if handshake.msg_type == HandshakeType.end_of_early_data:
                    self.__schedule.transcript.update(handshake.to_bytes())
                    break
            else:
                raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)

        self.__state = TLSHandshakeState.WAIT_FLIGHT2

    async def _process_wait_flight2(self):
        self.__record.key.install_recv_key(RecordKeyKind.HANDSHAKE, self.__schedule.client_handshake_traffic_secret)

        # クライアントに認証を求めない
        self.__state = TLSHandshakeState.WAIT_FINISHED

    async def _process_wait_cert(self):
        raise NotImplementedError

    async def _process_wait_cv(self):
        raise NotImplementedError

    async def _process_wait_finished(self, info: TLSClientHelloInfo):
        # Client Finished を受信する
        if info.early_data_exist and not self.__accept_early_data:
            while True:
                record = await self.__record.recv(skip_decode_err=True)
                if record:
                    break
        else:
            record = await self.__record.recv()

        handshake = TLSHandshake.from_bytes(record.fragment)
        self.check_client_finished(handshake.msg)

        # resumption 鍵の導出
        self.__schedule.transcript.update(handshake.to_bytes())
        self.__schedule.derive_resumption_secret()

        self.__record.key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)

        self.__state = TLSHandshakeState.CONNECTED

    def _parse_client_hello(self, client_hello: TLSClientHello) -> TLSClientHelloInfo:
        ext = []
        br = BytesReader(client_hello.extensions)
        while br.remaining_length > 0:
            tag = br.fixed(2)
            length = br.fixed(2)
            value = br.fixed(int.from_bytes(length))
            value = TLSExtension.from_bytes(tag + length + value, HandshakeType.client_hello)
            ext.append((value.extension_type, value))

        info = TLSClientHelloInfo(client_hello.legacy_session_id,
                                  client_hello.cipher_suites)

        # ClientHello の Extensions を解析する
        for tag, value in ext:
            match tag:
                case ExtensionType.supported_versions:
                    info.supported_versions = value.version
                case ExtensionType.key_share:
                    info.key_share = value
                case ExtensionType.pre_shared_key:
                    info.pre_shared_key = value
                case ExtensionType.psk_key_exchange_modes:
                    info.psk_key_exchange_modes = value.ke_modes
                case ExtensionType.supported_groups:
                    info.supported_groups = value.named_group_list
                case ExtensionType.signature_algorithms:
                    info.signature_algorithms = value.supported_signature_algorithms
                case ExtensionType.early_data:
                    info.early_data_exist = True
                case ExtensionType.cookie:
                    info.cookie = value
                case ExtensionType.server_name:
                    # server name によって処理は変化しない
                    continue
                case ExtensionType.encrypt_then_mac | ExtensionType.extended_master_secret \
                     | ExtensionType.ec_point_formats | ExtensionType.session_ticket | _:
                    # TLS 1.2 系、その他の Extension を無視する
                    continue

        return info

    def make_hrr(self, legacy_session_id: bytes, ext: bytes) -> TLSServerHello:
        hrr = TLSServerHello(
            0x0303,
            bytes.fromhex("CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91"
                          "C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C"),
            legacy_session_id,
            cipher_suite=self.__info.cipher_suite.cipher_suite,
            legacy_compression_method=0,
            extensions=ext,
        )
        return hrr

    async def send_certificate(self):
        certificate = Certificate.make(self.__cert.cert, b"").to_bytes()
        handshake = TLSHandshake(HandshakeType.certificate, len(certificate), certificate).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

    async def send_certificate_verify(self):
        # refer: RFC8446 §4.4.3
        signature_content = (
            b"\x20" * 64 +
            b"TLS 1.3, server CertificateVerify" +
            b"\x00" +
            self.__schedule.transcript.digest()
        )
        # TODO: sha256 固定を直す
        signature_content = hashlib.sha256(signature_content).digest()

        cv = CertificateVerify(self.__info.signature_algorithm,
                               self.__cert.sign(signature_content)).to_bytes()
        handshake = TLSHandshake(HandshakeType.certificate_verify, len(cv), cv).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

    async def send_finished(self):
        verify_data = HKDF.HMAC(self.__schedule.derive_finished_key("server"),
                                self.__schedule.transcript.digest())
        finished = Finished(verify_data).to_bytes()
        handshake = TLSHandshake(HandshakeType.finished, len(finished), finished).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

    def check_client_finished(self, verify_data: bytes):
        if len(verify_data) != 32:
            self.__record.alert(AlertLevel.fatal, AlertDescription.decrypt_error)

        finished_key = self.__schedule.derive_finished_key("client")
        actual_verify_data = HKDF.HMAC(finished_key, self.__schedule.transcript.digest())

        if actual_verify_data != verify_data:
            self.__record.alert(AlertLevel.fatal, AlertDescription.decrypt_error)


class TLSHandshakeState(Enum):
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
        self.__state = TLSHandshakeState.START

        self.__reader = reader
        self.__writer = writer

        self.__session_ticket = session_ticket

        self.__id = conn_id

        self.__schedule = KeySchedule()
        self.__cert = TLSCertificateManager("temp/key.pem", "temp/cert.pem")

        self.__record = TLSRecordLayer(reader, writer)
        self.__handshake = TLSHandshakeHandler(
            self.__record,
            self.__schedule,
            self.__session_ticket,
            self.__cert,
            accept_early_data,
        )

    async def process(self):
        print(f"[#{self.__id}] Connected.")

        await self.__handshake.run()

        print(f"[#{self.__id}] Handshake Finished.")

        await self._process_connected()

        self.__writer.close()
        await self.__writer.wait_closed()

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
                await self.__record.send(handshake, ContentType.handshake)
                self.__schedule.update_application_secrets("server")
                self.__record.key.install_send_key(RecordKeyKind.APPLICATION, self.__schedule.server_application_traffic_secret)
                pending_key_upd = False

            pln = await self.__record.recv()

            if pln.content_type == ContentType.alert:
                alert = Alert.from_bytes(pln.fragment)
                if alert.description == AlertDescription.close_notify:
                    print(f"[#{self.__id}] Close Connection.")
                    raise await self.__record.alert(AlertLevel.warning, AlertDescription.close_notify)
            elif pln.content_type == ContentType.application_data:
                print(f"[#{self.__id}] Received: {pln.fragment}")
            elif pln.content_type == ContentType.handshake:
                handshake = TLSHandshake.from_bytes(pln.fragment).validate().unwrap()

                if handshake.msg_type != HandshakeType.key_update:
                    raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)

                key_upd = TLSKeyUpdate.from_bytes(handshake.msg).validate().unwrap()

                if waiting_key_upd_res:
                    waiting_key_upd_res = False
                    if key_upd.request_update == KeyUpdateRequest.update_not_requested:
                        self.__schedule.update_application_secrets("client")
                        self.__record.key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                    else:
                        raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)
                else:
                    if key_upd.request_update == KeyUpdateRequest.update_not_requested:
                        self.__schedule.update_application_secrets("client")
                        self.__record.key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                    else:
                        self.__schedule.update_application_secrets("client")
                        self.__record.key.install_recv_key(RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret)
                        pending_key_upd = True
            else:
                raise await self.__record.alert(AlertLevel.fatal, AlertDescription.unexpected_message)

    async def send_new_session_ticket(self):
        ticket_nonce = secrets.token_bytes(8)
        ticket_age_add = secrets.randbits(32)
        psk = self.__schedule.derive_psk(ticket_nonce)
        ticket = self.__session_ticket.create_ticket(ticket_age_add, psk)
        nst = NewSessionTicket(
            86400,
            ticket_age_add,
            ticket_nonce,
            ticket,
            EarlyDataIndicationNewSessionTicket(
                max_early_data_size=4096,
            ).to_bytes(),
        ).to_bytes()

        handshake = TLSHandshake(HandshakeType.new_session_ticket, len(nst), nst).to_bytes()
        await self.__record.send(handshake, ContentType.handshake)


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
