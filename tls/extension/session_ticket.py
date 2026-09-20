from dataclasses import dataclass

from reader.struct import TLSExtension
from tls.common import ExtensionType

# RFC8447, RFC5077 §3.2 を参照。

__all__ = ["SessionTicket"]

"""
If the client does not have a ticket and is prepared to receive one in the NewSessionTicket handshake message,
then it MUST include a zero-length ticket in the SessionTicket extension.
"""


@dataclass
class SessionTicket(TLSExtension):
    extension_type = ExtensionType.session_ticket

    ticket: bytes
