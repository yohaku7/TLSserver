# refer: SEC 1 v2.0 §2.3.3, §2.3.5, §2.3.7 (https://www.secg.org/sec1-v2.pdf)

from crypto.ecc.conversion import (bytes_to_field_element,
                                   field_element_to_bytes)
from crypto.ecc.curve import EllipticCurve
from crypto.ecc.field import root_mod
from crypto.ecc.point import ECPoint, InfinityPoint, Point


def encode_point(
    point: Point, curve: EllipticCurve, *, compress: bool = False
) -> bytes:
    # 楕円曲線は奇素数体上にあるものと仮定する。
    if isinstance(point, InfinityPoint):
        return b"\x00"
    x = point.x
    y = point.y
    if compress:
        X = field_element_to_bytes(x, curve.domain.p)
        y_tilde = y % 2
        if y_tilde == 0:
            Y = b"\x02"
        else:
            Y = b"\x03"
        return Y + X
    X = field_element_to_bytes(x, curve.domain.p)
    Y = field_element_to_bytes(y, curve.domain.p)
    return b"\x04" + X + Y


def decode_point(encoded: bytes, curve: EllipticCurve) -> Point:
    # 楕円曲線は奇素数体上にあるものと仮定する。
    if encoded == b"\x00":
        return ECPoint.INFINITY
    coordinate_len = (curve.domain.p.bit_length() + 7) // 8
    if len(encoded) == coordinate_len + 1:
        Y = encoded[0].to_bytes(1)
        X = encoded[1:]
        x = bytes_to_field_element(X, curve.domain.p)
        if Y == b"\x02":
            y_tilde = 0
        elif Y == b"\x03":
            y_tilde = 1
        else:
            raise ValueError("invalid y-coordinate")
        alpha = (x**3 + curve.domain.a * x + curve.domain.b) % curve.domain.p
        beta = root_mod(alpha, curve.domain.p)
        if (beta % 2) == y_tilde:
            y = beta
        else:
            y = curve.domain.p - beta
        return ECPoint(x, y)
    elif len(encoded) == 2 * coordinate_len + 1:
        W = encoded[0].to_bytes(1)
        X = encoded[1 : 1 + coordinate_len]
        Y = encoded[1 + coordinate_len :]
        if W != b"\x04":
            raise ValueError("invalid point header")
        x = bytes_to_field_element(X, curve.domain.p)
        y = bytes_to_field_element(Y, curve.domain.p)
        P = ECPoint(x, y)
        if not curve.on_curve(P):
            raise ValueError("decoded point is not on the curve")
        return P
    else:
        raise ValueError("invalid length")
