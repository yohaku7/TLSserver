# refer: NIST SP 800-56A §5.6.2.3.3, §5.6.2.3.4 (https://doi.org/10.6028/nist.sp.800-56ar3)
from crypto.ecc.curve import EllipticCurve
from crypto.ecc.key import ECPublicKey
from crypto.ecc.point import InfinityPoint, Point


def ecc_full_public_key_validation(
    point: Point, curve: EllipticCurve
) -> ECPublicKey | None:
    # 楕円曲線は奇素数体上にあると仮定する。
    if isinstance(point, InfinityPoint):
        return None

    x = point.x
    y = point.y
    if not (0 <= x <= curve.domain.p - 1):
        return None
    if not (0 <= y <= curve.domain.p - 1):
        return None
    if not curve.on_curve(point):
        return None
    nQ = curve.scalar_mul(point, curve.domain.n)
    if not isinstance(nQ, InfinityPoint):
        return None
    return ECPublicKey(point, curve)


def ecc_partial_public_key_validation(
    point: Point, curve: EllipticCurve
) -> ECPublicKey | None:
    # 楕円曲線は奇素数体上にあると仮定する。
    if isinstance(point, InfinityPoint):
        return None

    x = point.x
    y = point.y
    if not (0 <= x <= curve.domain.p - 1):
        return None
    if not (0 <= y <= curve.domain.p - 1):
        return None
    if not curve.on_curve(point):
        return None
    return ECPublicKey(point, curve)
