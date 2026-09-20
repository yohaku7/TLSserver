# refer: RFC 8017 Appendix A. (https://www.rfc-editor.org/info/rfc8017/)
from dataclasses import dataclass


@dataclass(frozen=True)
class RSAPublicKey:
    modulus: int
    exponent: int


@dataclass(frozen=True)
class RSAPrivateKey:
    modulus: int
    d: int
