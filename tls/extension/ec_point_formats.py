from reader.struct import TLSExtension, vector
from tls.common import ExtensionType

__all__ = ["ECPointFormats"]

from tls.common.ec_point_format import ECPointFormat

# Reference: RFC8422, https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-9


class ECPointFormats(TLSExtension):
    extension_type = ExtensionType.ec_point_formats

    ec_point_formats: vector[1, ECPointFormat]
