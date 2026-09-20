from dataclasses import dataclass

from reader.struct import TLSHandshake, variable
from tls.common import HandshakeType, SignatureScheme

__all__ = ["CertificateVerify"]


@dataclass
class CertificateVerify(TLSHandshake):
    handshake_type = HandshakeType.certificate_verify

    algorithm: SignatureScheme
    signature: variable[2]
