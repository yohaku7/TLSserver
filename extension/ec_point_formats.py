from common import ExtensionType
from reader.struct import TLSIntEnum, vector, TLSExtension

__all__ = ["ECPointFormats"]


# Reference: RFC8422, https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-9


class ECPointFormat(TLSIntEnum):
    byte_length = 1

    uncompressed = 0
    ansiX962_compressed_prime = 1
    ansiX962_compressed_char2 = 2


class ECPointFormats(TLSExtension):
    extension_type = ExtensionType.ec_point_formats

    ec_point_formats: vector[1, ECPointFormat]
