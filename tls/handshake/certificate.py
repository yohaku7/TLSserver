from dataclasses import dataclass

from reader.struct import TLSHandshake, TLSObject, variable, vector
from tls.common import HandshakeType

__all__ = ["CertificateEntry", "Certificate"]


@dataclass
class CertificateEntry(TLSObject):
    cert_data: variable[3]
    extensions: variable[2]


@dataclass
class Certificate(TLSHandshake):
    handshake_type = HandshakeType.certificate

    certificate_request_context: variable[1]
    certificate_list: vector[3, CertificateEntry]

    @staticmethod
    def make(cert_data: bytes, extensions: bytes):
        entry = CertificateEntry(cert_data, extensions)
        return Certificate(b"", [entry])
