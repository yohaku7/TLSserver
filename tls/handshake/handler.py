import secrets
from dataclasses import dataclass
from enum import Enum, auto

from crypto.hash import SHA256, SHA384
from reader import BytesReader
from reader.struct import TLSExtension
from tls.authentication import TLSCertificateManager, TLSClientCertificate
from tls.common import (CipherSuite, CipherSuiteInfo, ContentType,
                        ExtensionType, HandshakeType, NamedGroup,
                        ProtocolVersion, PskKeyExchangeMode, SignatureScheme,
                        TLSAlertException)
from tls.common.alert_description import AlertDescription
from tls.extension import (Cookie, EarlyDataIndicationEncryptedExtensions,
                           KeyShareClientHello, KeyShareEntry,
                           KeyShareHelloRetryRequest, KeyShareServerHello,
                           PreSharedKeyClientHello, PreSharedKeyServerHello,
                           SignatureAlgorithms, SupportedVersionsServerHello)
from tls.handshake import (Certificate, CertificateRequest, CertificateVerify,
                           EncryptedExtensions, EndOfEarlyData, Finished,
                           TLSClientHello, TLSClientHelloInfo,
                           TLSHandshakeHeader, TLSServerHello)
from tls.key_exchange import create_key_exchange
from tls.key_schedule import KeySchedule
from tls.record import RecordKeyKind, TLSRecordLayer
from tls.resumption import SessionTicketManager


class TLSHandshakeHandlerState(Enum):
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


class TLSHandshakeHandler:
    @dataclass
    class NegotiatedInfo:
        __cipher_suite: CipherSuiteInfo | None = None
        __protocol_version: ProtocolVersion | None = None
        __named_group: NamedGroup | None = None
        __accept_early_data: bool | None = None
        __signature_algorithm: SignatureScheme | None = None
        __key_schedule: KeySchedule | None = None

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

        @property
        def key_schedule(self):
            return self.__key_schedule

        @key_schedule.setter
        def key_schedule(self, value: KeySchedule):
            self.__key_schedule = value

    SUPPORTED_CIPHER_SUITES = (
        CipherSuiteInfo(
            CipherSuite.TLS_AES_128_GCM_SHA256,
            SHA256,
        ),
        CipherSuiteInfo(
            CipherSuite.TLS_AES_256_GCM_SHA384,
            SHA384,
        ),
    )
    SUPPORTED_PROTOCOL_VERSION = (ProtocolVersion.TLS_1_3,)
    SUPPORTED_NAMED_GROUP = (
        NamedGroup.x25519,
        NamedGroup.secp256r1,
        NamedGroup.secp384r1,
        NamedGroup.secp521r1,
    )
    SUPPORTED_SIGNATURE_SCHEME = (SignatureScheme.ecdsa_secp256r1_sha256,)
    SUPPORTED_PSK_KEY_EXCHANGE_MODES = (
        PskKeyExchangeMode.psk_dhe_ke,
        PskKeyExchangeMode.psk_ke,
    )

    def __init__(
        self,
        record_layer: TLSRecordLayer,
        session_ticket: SessionTicketManager,
        certificate: TLSCertificateManager,
        accept_early_data: bool,
        request_client_certificate: bool,
        key_log_file_path: str | None = None,
    ):
        self.__state = TLSHandshakeHandlerState.START

        self.__raw_client_hello: bytes | None = None
        self.__server_hello: TLSServerHello | None = None
        self.__end_of_early_data: bytes | None = None
        self.__hrr: bytes | None = None
        self.__enable_compatibility_mode: bool = False

        self.__info = TLSHandshakeHandler.NegotiatedInfo()

        self.__record = record_layer
        self.__schedule: KeySchedule

        self.__shared_secret = None

        self.__ticket = session_ticket
        self.__cert = certificate
        self.__accept_early_data = accept_early_data
        self.__certificate_request = request_client_certificate
        self.__key_log_file_path = key_log_file_path

    @property
    def negotiated_info(self) -> NegotiatedInfo:
        return self.__info

    async def run(self):
        ch = await self._process_start()
        while self.__state != TLSHandshakeHandlerState.NEGOTIATED:
            if self.__state == TLSHandshakeHandlerState.RECVD_CH:
                await self._process_recvd_ch(ch)
            elif self.__state == TLSHandshakeHandlerState.START:
                ch = await self._process_start()

        assert self.__state == TLSHandshakeHandlerState.NEGOTIATED
        await self._process_negotiated(ch)

        if self.__state == TLSHandshakeHandlerState.WAIT_EOED:
            await self._process_wait_eoed()

        assert self.__state == TLSHandshakeHandlerState.WAIT_FLIGHT2
        await self._process_wait_flight2()

        if self.__state == TLSHandshakeHandlerState.WAIT_CERT:
            await self._process_wait_cert()

        assert self.__state == TLSHandshakeHandlerState.WAIT_FINISHED
        await self._process_wait_finished(ch)

        assert self.__state == TLSHandshakeHandlerState.CONNECTED

        self.__info.key_schedule = self.__schedule

    # Negotiate
    async def negotiate_cipher_suite(
        self, offered: list[CipherSuite | int]
    ) -> CipherSuiteInfo:
        for supported in TLSHandshakeHandler.SUPPORTED_CIPHER_SUITES:
            if supported.cipher_suite in offered:
                return supported
        raise TLSAlertException(AlertDescription.handshake_failure)

    async def negotiate_protocol_version(
        self, offered: list[ProtocolVersion | int]
    ) -> ProtocolVersion:
        for supported in TLSHandshakeHandler.SUPPORTED_PROTOCOL_VERSION:
            if supported in offered:
                return supported
        # refer: RFC8446 Appendix. D.2
        # If the "supported_versions" extension is absent and the server only supports versions
        # greater than ClientHello.legacy_version, the server MUST abort the handshake with a
        # "protocol_version" alert.
        raise TLSAlertException(AlertDescription.protocol_version)

    async def negotiate_named_group(
        self, offered: list[NamedGroup | int]
    ) -> NamedGroup:
        for supported in TLSHandshakeHandler.SUPPORTED_NAMED_GROUP:
            if supported in offered:
                return supported
        raise TLSAlertException(AlertDescription.handshake_failure)

    async def negotiate_signature_algorithm(
        self, offered: list[SignatureScheme | int]
    ) -> SignatureScheme:
        for supported in TLSHandshakeHandler.SUPPORTED_SIGNATURE_SCHEME:
            if supported in offered:
                return supported
        raise TLSAlertException(AlertDescription.handshake_failure)

    async def negotiate_psk_ke_mode(
        self, offered: list[PskKeyExchangeMode | int]
    ) -> PskKeyExchangeMode:
        for supported in TLSHandshakeHandler.SUPPORTED_PSK_KEY_EXCHANGE_MODES:
            if supported in offered:
                return supported
        raise TLSAlertException(AlertDescription.handshake_failure)

    async def negotiate_psk(
        self, pre_shared_key: PreSharedKeyClientHello
    ) -> PreSharedKeyServerHello | None:
        selected_index = 0

        # refer: RFC9846 §4.3.11
        # Prior to accepting PSK key establishment, the server MUST validate the corresponding binder value
        # (see Section 4.3.11.2 below). If this value is not present or does not validate, the server
        # MUST abort the handshake.
        if len(pre_shared_key.identities) < selected_index + 1:
            raise TLSAlertException(AlertDescription.illegal_parameter)
        if len(pre_shared_key.binders) < selected_index + 1:
            raise TLSAlertException(AlertDescription.illegal_parameter)
        if len(pre_shared_key.identities) != len(pre_shared_key.binders):
            raise TLSAlertException(AlertDescription.illegal_parameter)

        # psk の復号。チケットが不正だった場合は通常のハンドシェイクにフォールバックする。
        decrypted = self.__ticket.decrypt_ticket(
            pre_shared_key.identities[selected_index].identity
        )
        if decrypted is None:
            return None
        psk, ticket_age_add = decrypted

        # チケット年齢の検証。不可だった場合は 0-RTT を拒否する。
        age = pre_shared_key.identities[selected_index].obfuscated_ticket_age
        age %= 2**32
        age -= ticket_age_add
        if age > 86400 * 1000:
            return None

        # binder_key の導出
        self.__schedule.psk = psk
        self.__schedule.derive_binder_key()

        # binder 値の検証
        truncated = self.__raw_client_hello[: -pre_shared_key.binder_truncate_length]
        binder = pre_shared_key.binders[selected_index].psk_binder_entry
        valid = self.__schedule.verify_psk_binder(truncated, binder)
        if not valid:
            raise TLSAlertException(AlertDescription.decrypt_error)

        return PreSharedKeyServerHello(selected_identity=selected_index)

    async def negotiate_key_share(
        self, key_share: KeyShareClientHello, named_group: NamedGroup
    ) -> KeyShareServerHello | None:
        key_exchange = create_key_exchange(named_group)

        for client_share in key_share.client_shares:
            if client_share.group == named_group:
                self.__shared_secret = key_exchange.exchange(client_share.key_exchange)
                return KeyShareServerHello(
                    server_share=KeyShareEntry(
                        named_group,
                        key_exchange.key_exchange,
                    )
                )
        return None

    async def negotiate(self, ch: TLSClientHelloInfo) -> TLSServerHello:
        self.__info.cipher_suite = await self.negotiate_cipher_suite(ch.cipher_suites)
        if self.__hrr is None:
            # Transcript Hash, KeySchedule, Record Layer にハッシュ関数を適用する
            self.__schedule = KeySchedule(
                self.__info.cipher_suite.hash_algorithm,
                ch.random,
                self.__key_log_file_path,
            )
            self.__record.set_cipher_suite(self.__info.cipher_suite)

        # refer: RFC9846 §9.2
        server_ext = []
        missing_ext = False

        # TLS1.3 しか対応していないので、このような処理にする
        if not ch.supported_versions:
            # refer: RFC8446 Appendix. D.2
            raise TLSAlertException(AlertDescription.protocol_version)
        self.__info.protocol_version = await self.negotiate_protocol_version(
            ch.supported_versions
        )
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
            raise TLSAlertException(AlertDescription.missing_extension)

        # PSK が確立できるならば確立する

        # * "pre_shared_key" is REQUIRED for PSK key agreement.
        # * "psk_key_exchange_modes" is REQUIRED for PSK key agreement.
        if ch.pre_shared_key and ch.psk_key_exchange_modes:
            psk_key_exchange_mode = await self.negotiate_psk_ke_mode(
                ch.psk_key_exchange_modes
            )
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
            raise TLSAlertException(AlertDescription.missing_extension)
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
            raise TLSAlertException(AlertDescription.missing_extension)
        self.__info.signature_algorithm = await self.negotiate_signature_algorithm(
            ch.signature_algorithms
        )

        # (EC)DHE を行う
        if not ch.supported_groups:
            raise TLSAlertException(AlertDescription.missing_extension)
        assert (
            ch.key_share is not None
        )  # この前にチェックされているはずなので、Alert を送信するものではない

        self.__info.named_group = await self.negotiate_named_group(ch.supported_groups)
        key_share_ext = await self.negotiate_key_share(
            ch.key_share, self.__info.named_group
        )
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
        # ClientHello の受信、検証
        if self.__hrr is not None:
            hs_fragment = await self.__record.recv_handshake_message(
                skip_application_data=True
            )
        else:
            hs_fragment = await self.__record.recv_handshake_message()

        self.__raw_client_hello = hs_fragment
        br = BytesReader(hs_fragment)
        header = TLSHandshakeHeader.from_reader(br)
        if header.handshake_type != HandshakeType.client_hello:
            raise TLSAlertException(AlertDescription.unexpected_message)
        handshake = TLSClientHello.from_reader(br, require_eof=True)

        # ミドルボックス互換モードを必要に応じて有効にする
        if len(handshake.legacy_session_id) > 0:
            self.__enable_compatibility_mode = True

        ch_info = self._parse_client_hello(handshake)

        # Transcript Hash に MessageHash(ClientHello1) と HelloRetryRequest を含める
        if ch_info.cookie is not None:
            self.__schedule.transcript.reset_with_cookie(ch_info.cookie.cookie)
            self.__schedule.transcript.update(self.__hrr)

        self.__state = TLSHandshakeHandlerState.RECVD_CH

        return ch_info

    async def _process_recvd_ch(self, info: TLSClientHelloInfo):
        server_hello = await self.negotiate(info)

        # Transcript Hash に ClientHello1 or ClientHello2 を含める
        self.__schedule.transcript.update(self.__raw_client_hello)
        # early 鍵の導出
        self.__schedule.derive_early_secrets()

        data = server_hello.to_bytes()
        await self.__record.send(data, ContentType.handshake)

        if self.__enable_compatibility_mode and self.__hrr is None:
            await self.__record.send(b"\x01", ContentType.change_cipher_spec)

        if server_hello.is_hello_retry_request:
            self.__hrr = data
            self.__state = TLSHandshakeHandlerState.START
        else:
            self.__schedule.transcript.update(data)
            self.__state = TLSHandshakeHandlerState.NEGOTIATED

    async def _process_negotiated(self, info: TLSClientHelloInfo):
        # Handshake 鍵の導出
        self.__schedule.derive_handshake_secrets(self.__shared_secret)

        self.__record.key.install_send_key(
            RecordKeyKind.HANDSHAKE, self.__schedule.server_handshake_traffic_secret
        )

        # Encrypted Extensions の送信
        if info.early_data_exist and self.__accept_early_data:
            enc_ext = [
                EarlyDataIndicationEncryptedExtensions().to_bytes(),
            ]
        else:
            enc_ext = []
        handshake = EncryptedExtensions(b"".join(enc_ext)).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

        # （クライアントを認証する場合）CertificateRequest の送信
        # refer: RFC9846 §4.4.2
        # Servers which are authenticating with a resumption PSK MUST NOT send the CertificateRequest message
        # in the main handshake, though they MAY send it in post-handshake authentication (see Section 4.7.2)
        # provided that the client has sent the "post_handshake_auth" extension (see Section 4.3.6).
        if self.__certificate_request and not self.__schedule.negotiated_psk:
            await self.send_certificate_request()

        # (Certificate、CertificateVerify)、Finished の送信
        if not self.__schedule.negotiated_psk:
            await self.send_certificate()
            await self.send_certificate_verify()
        await self.send_finished()

        # application 鍵の導出
        self.__schedule.derive_application_secrets()
        self.__record.key.install_send_key(
            RecordKeyKind.APPLICATION, self.__schedule.server_application_traffic_secret
        )

        # 0-RTT の分岐
        if info.early_data_exist and self.__accept_early_data:
            self.__state = TLSHandshakeHandlerState.WAIT_EOED
        else:
            self.__state = TLSHandshakeHandlerState.WAIT_FLIGHT2

    async def _process_wait_eoed(self):
        self.__record.key.install_recv_key(
            RecordKeyKind.EARLY, self.__schedule.client_early_traffic_secret
        )

        # EndOfEarlyData を受信するまで Early Data を受信する
        while True:
            pln = await self.__record.recv()

            if pln.content_type == ContentType.application_data:
                content = pln.fragment.decode()
                print(f"Early_data: {content.encode()}")
            elif pln.content_type == ContentType.handshake:
                br = BytesReader(pln.fragment)
                header = TLSHandshakeHeader.from_reader(br)
                eoed = EndOfEarlyData.from_reader(br, require_eof=True)
                if header.handshake_type == HandshakeType.end_of_early_data:
                    self.__schedule.transcript.update(eoed.to_bytes())
                    break
            else:
                raise TLSAlertException(AlertDescription.unexpected_message)

        self.__state = TLSHandshakeHandlerState.WAIT_FLIGHT2

    async def _process_wait_flight2(self):
        self.__record.key.install_recv_key(
            RecordKeyKind.HANDSHAKE, self.__schedule.client_handshake_traffic_secret
        )

        # クライアントの認証の分岐
        if self.__certificate_request and not self.__schedule.negotiated_psk:
            self.__state = TLSHandshakeHandlerState.WAIT_CERT
        else:
            self.__state = TLSHandshakeHandlerState.WAIT_FINISHED

    async def _process_wait_cert(self):
        # Client Certificate を受信する
        fragment = await self.__record.recv_handshake_message()
        br = BytesReader(fragment)
        header = TLSHandshakeHeader.from_reader(br)
        if header.handshake_type != HandshakeType.certificate:
            raise TLSAlertException(AlertDescription.unexpected_message)
        certificate = Certificate.from_reader(br, require_eof=True)
        self.__schedule.transcript.update(certificate.to_bytes())

        # クライアントの証明書がない場合、認証しない
        if len(certificate.certificate_list) == 0:
            self.__state = TLSHandshakeHandlerState.WAIT_FINISHED
            return

        cert = TLSClientCertificate(certificate.certificate_list)

        # Client CertificateVerify を受信する
        fragment = await self.__record.recv_handshake_message()
        br = BytesReader(fragment)
        header = TLSHandshakeHeader.from_reader(br)
        if header.handshake_type != HandshakeType.certificate_verify:
            raise TLSAlertException(AlertDescription.unexpected_message)
        cert_verify = CertificateVerify.from_reader(br, require_eof=True)
        signature_content = (
            b"\x20" * 64
            + b"TLS 1.3, client CertificateVerify"
            + b"\x00"
            + self.__schedule.transcript.digest()
        )
        if not cert.verify(signature_content, cert_verify.signature, SHA256):
            raise TLSAlertException(AlertDescription.decrypt_error)
        self.__schedule.transcript.update(cert_verify.to_bytes())

        self.__state = TLSHandshakeHandlerState.WAIT_FINISHED

    async def _process_wait_finished(self, info: TLSClientHelloInfo):
        # Client Finished を受信する
        if info.early_data_exist and not self.__accept_early_data:
            fragment = await self.__record.recv_handshake_message(
                skip_application_data=True
            )
        else:
            fragment = await self.__record.recv_handshake_message()

        br = BytesReader(fragment)
        header = TLSHandshakeHeader.from_reader(br)
        if header.handshake_type != HandshakeType.finished:
            raise TLSAlertException(AlertDescription.unexpected_message)
        finished = Finished.from_reader(br, require_eof=True)
        self.check_client_finished(finished.verify_data)

        # resumption 鍵の導出
        self.__schedule.transcript.update(finished.to_bytes())
        self.__schedule.derive_resumption_secret()

        self.__record.key.install_recv_key(
            RecordKeyKind.APPLICATION, self.__schedule.client_application_traffic_secret
        )

        self.__state = TLSHandshakeHandlerState.CONNECTED

    def _parse_client_hello(self, client_hello: TLSClientHello) -> TLSClientHelloInfo:
        ext = []
        br = BytesReader(client_hello.extensions)
        while br.remaining_length > 0:
            value = TLSExtension.from_reader(br, HandshakeType.client_hello)
            ext.append(value)

        info = TLSClientHelloInfo(
            client_hello.random,
            client_hello.legacy_session_id,
            client_hello.cipher_suites,
        )

        # ClientHello の Extensions を解析する
        for value in ext:
            match value.extension_type:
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
                case (
                    ExtensionType.encrypt_then_mac
                    | ExtensionType.extended_master_secret
                    | ExtensionType.ec_point_formats
                    | ExtensionType.session_ticket
                    | _
                ):
                    # TLS 1.2 系、その他の Extension を無視する
                    continue

        return info

    def make_hrr(self, legacy_session_id: bytes, ext: bytes) -> TLSServerHello:
        hrr = TLSServerHello(
            0x0303,
            bytes.fromhex(
                "CF 21 AD 74 E5 9A 61 11 BE 1D 8C 02 1E 65 B8 91"
                "C2 A2 11 16 7A BB 8C 5E 07 9E 09 E2 C8 A8 33 9C"
            ),
            legacy_session_id,
            cipher_suite=self.__info.cipher_suite.cipher_suite,
            legacy_compression_method=0,
            extensions=ext,
        )
        return hrr

    async def send_certificate_request(self):
        ext = [
            SignatureAlgorithms(
                [
                    SignatureScheme.ecdsa_secp256r1_sha256,
                ]
            ).to_bytes(),
        ]
        handshake = CertificateRequest(b"", b"".join(ext)).to_bytes()
        self.__schedule.transcript.update(handshake)
        await self.__record.send(handshake, ContentType.handshake)

    async def send_certificate(self):
        certificate = Certificate.make(self.__cert.cert, b"").to_bytes()
        self.__schedule.transcript.update(certificate)
        await self.__record.send(certificate, ContentType.handshake)

    async def send_certificate_verify(self):
        # refer: RFC8446 §4.4.3
        signature_content = (
            b"\x20" * 64
            + b"TLS 1.3, server CertificateVerify"
            + b"\x00"
            + self.__schedule.transcript.digest()
        )

        cv = CertificateVerify(
            self.__info.signature_algorithm,
            self.__cert.sign(signature_content, SHA256),
        ).to_bytes()
        self.__schedule.transcript.update(cv)
        await self.__record.send(cv, ContentType.handshake)

    async def send_finished(self):
        verify_data = self.__schedule.derive_finished_verify_data("server")
        finished = Finished(verify_data).to_bytes()
        self.__schedule.transcript.update(finished)
        await self.__record.send(finished, ContentType.handshake)

    def check_client_finished(self, verify_data: bytes):
        if len(verify_data) != self.__info.cipher_suite.hash_algorithm.digest_size:
            raise TLSAlertException(AlertDescription.decrypt_error)

        actual_verify_data = self.__schedule.derive_finished_verify_data("client")
        if actual_verify_data != verify_data:
            raise TLSAlertException(AlertDescription.decrypt_error)
