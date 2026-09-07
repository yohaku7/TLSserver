from dataclasses import dataclass

from reader.struct import TLSObject, variable, vector


@dataclass
class CertificateEntry(TLSObject):
    cert_data: variable[3]
    extensions: variable[2]


@dataclass
class Certificate(TLSObject):
    certificate_request_context: variable[1]
    certificate_list: vector[3, CertificateEntry]

    @staticmethod
    def make(cert_data: bytes, extensions: bytes):
        entry = CertificateEntry(cert_data, extensions)
        return Certificate(b"", [entry])
