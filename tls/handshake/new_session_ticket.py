from dataclasses import dataclass

__all__ = ["NewSessionTicket"]

from reader.struct import TLSHandshake, uint32, variable
from tls.common import HandshakeType


@dataclass
class NewSessionTicket(TLSHandshake):
    handshake_type = HandshakeType.new_session_ticket

    ticket_lifetime: uint32
    ticket_age_add: uint32
    ticket_nonce: variable[1]
    ticket: variable[2]
    extensions: variable[2]
