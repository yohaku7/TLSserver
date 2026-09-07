from dataclasses import dataclass

__all__ = ["NewSessionTicket"]

from reader.struct import TLSObject, uint32, variable


@dataclass
class NewSessionTicket(TLSObject):
    ticket_lifetime: uint32
    ticket_age_add: uint32
    ticket_nonce: variable[1]
    ticket: variable[2]
    extensions: variable[2]
