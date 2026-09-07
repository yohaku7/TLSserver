from dataclasses import dataclass

from common import SignatureScheme
from reader.struct import TLSObject, variable


@dataclass
class CertificateVerify(TLSObject):
    algorithm: SignatureScheme
    signature: variable[2]
