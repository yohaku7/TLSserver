# -*- coding: UTF-8 -*-
import asyncio
import secrets

from reader import BytesReader
from tls.authentication import TLSCertificateManager
from tls.common import (AlertDescription, AlertLevel, ContentType,
                        HandshakeType, KeyUpdateRequest, PeerTLSAlertException,
                        TLSAlertException)
from tls.extension import EarlyDataIndicationNewSessionTicket
from tls.handshake import NewSessionTicket, TLSHandshakeHeader, TLSKeyUpdate
from tls.handshake.handler import TLSHandshakeHandler
from tls.key_schedule import KeySchedule
from tls.record import TLSRecordLayer
from tls.resumption import SessionTicketManager


class TLSServerConnection:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_ticket: SessionTicketManager,
        conn_id: int,
        accept_early_data: bool,
        request_client_certificate: bool,
    ):
        self.__reader = reader
        self.__writer = writer

        self.__record = TLSRecordLayer(self.__reader, self.__writer)
        self.__session_ticket = session_ticket

        self.__id = conn_id

        self.__cert = TLSCertificateManager(
            "temp/cert/server.key", "temp/cert/server.crt"
        )

        self.__handshake = TLSHandshakeHandler(
            self.__record,
            self.__session_ticket,
            self.__cert,
            accept_early_data,
            request_client_certificate,
            "temp/keylog.txt",
        )

    async def process(self):
        try:
            await self._process()
        except TLSAlertException as e:
            print(
                f"[#{self.__id}] Alert Sent. Close. level = {e.level.name}, desc = {e.desc.name}"
            )
            await self.__record.send_alert_and_close(e.level, e.desc)
            return
        except PeerTLSAlertException as e:
            if (
                e.level == AlertLevel.warning
                and e.desc == AlertDescription.close_notify
            ):
                print(f"[#{self.__id}] Connection Closed.")
                await self.__record.send_alert_and_close(e.level, e.desc)
                return
            print(
                f"[#{self.__id}] Alert Received. level = {e.level.name}, desc = {e.desc.name}"
            )
            await self.__record.close()
            return

    async def _process(self):
        print(f"[#{self.__id}] Connected.")

        await self.__handshake.run()

        print(f"[#{self.__id}] Handshake Finished.")

        await self._process_connected()

        self.__writer.close()
        await self.__writer.wait_closed()

    async def _process_connected(self):
        key_schedule = self.__handshake.negotiated_info.key_schedule

        # Session Ticket の発行
        await self.send_new_session_ticket(key_schedule)

        waiting_key_upd_res = False
        pending_key_upd = False

        # Application Data, Key Update を受信する
        while True:
            if pending_key_upd:
                key_upd = TLSKeyUpdate(KeyUpdateRequest.update_not_requested)
                key_upd = key_upd.to_bytes()
                await self.__record.send(key_upd, ContentType.handshake)
                self.__record.key.update_send_key()
                pending_key_upd = False

            pln = await self.__record.recv()

            if pln.content_type == ContentType.application_data:
                print(
                    f'[#{self.__id}] Received: "{pln.fragment.decode().removesuffix("\n")}"'
                )
                await self.__record.send(pln.fragment, ContentType.application_data)
            elif pln.content_type == ContentType.handshake:
                br = BytesReader(pln.fragment)
                header = TLSHandshakeHeader.from_reader(br)

                if header.handshake_type != HandshakeType.key_update:
                    raise TLSAlertException(AlertDescription.unexpected_message)
                key_upd = TLSKeyUpdate.from_reader(br)

                if waiting_key_upd_res:
                    waiting_key_upd_res = False
                    if key_upd.request_update == KeyUpdateRequest.update_not_requested:
                        self.__record.key.update_recv_key()
                    else:
                        raise TLSAlertException(AlertDescription.unexpected_message)
                else:
                    self.__record.key.update_recv_key()
                    pending_key_upd = (
                        key_upd.request_update == KeyUpdateRequest.update_requested
                    )
            else:
                raise TLSAlertException(AlertDescription.unexpected_message)

    async def send_new_session_ticket(self, schedule: KeySchedule):
        ticket_nonce = secrets.token_bytes(8)
        ticket_age_add = secrets.randbits(32)
        psk = schedule.derive_psk(ticket_nonce)
        ticket = self.__session_ticket.create_ticket(ticket_age_add, psk)
        nst = NewSessionTicket(
            86400,
            ticket_age_add,
            ticket_nonce,
            ticket,
            EarlyDataIndicationNewSessionTicket(
                max_early_data_size=4096,
            ).to_bytes(),
        )
        await self.__record.send(nst.to_bytes(), ContentType.handshake)


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    session_ticket: SessionTicketManager,
    id: int,
):
    conn = TLSServerConnection(reader, writer, session_ticket, id, True, False)

    try:
        await conn.process()
    except asyncio.IncompleteReadError:
        print(f"[#{id}] Client abruptly disconnected.")
    except Exception as e:
        raise e
    finally:
        if not writer.is_closing():
            writer.close()
            await writer.wait_closed()


async def main():
    session_ticket = SessionTicketManager()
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
