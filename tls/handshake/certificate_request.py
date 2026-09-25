from dataclasses import dataclass

from reader.struct import TLSHandshake, variable
from tls.common import HandshakeType


__all__ = ["CertificateRequest"]


@dataclass
class CertificateRequest(TLSHandshake):
    handshake_type = HandshakeType.certificate_request

    certificate_request_context: variable[1]
    extensions: variable[2]
