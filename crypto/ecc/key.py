from dataclasses import dataclass

from crypto.ecc.curve import EllipticCurve
from crypto.ecc.point import ECPoint


@dataclass(frozen=True)
class ECPrivateKey:
    scalar: int
    curve: EllipticCurve

    def __post_init__(self):
        assert 1 <= self.scalar <= self.curve.domain.n - 1

    @property
    def public_key(self) -> "ECPublicKey":
        point = self.curve.scalar_mul(self.curve.G, self.scalar)
        assert isinstance(point, ECPoint)
        return ECPublicKey(point, self.curve)


@dataclass(frozen=True)
class ECPublicKey:
    point: ECPoint
    curve: EllipticCurve
