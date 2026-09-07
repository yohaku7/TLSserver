from dataclasses import dataclass

from common import SignatureScheme, ExtensionType
from reader.struct import TLSExtension, vector


@dataclass
class SignatureAlgorithms(TLSExtension):
    extension_type = ExtensionType.signature_algorithms

    supported_signature_algorithms: vector[2, SignatureScheme]


@dataclass
class SignatureAlgorithmsCert(TLSExtension):
    extension_type = ExtensionType.signature_algorithms_cert

    supported_signature_algorithms: vector[2, SignatureScheme]
