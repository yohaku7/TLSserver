# refer: NIST SP 800-186 (https://doi.org/10.6028/NIST.SP.800-186)
from abc import ABCMeta, abstractmethod
from dataclasses import dataclass

from crypto.ecc.field import root_mod
from crypto.ecc.point import ECPoint, Point


@dataclass(frozen=True)
class ECCDomainParameters:
    p: int
    a: int
    b: int
    G: ECPoint
    n: int
    h: int
    min_security_strength: int | None = None
    max_security_strength: int | None = None


@dataclass(frozen=True)
class EllipticCurve(metaclass=ABCMeta):
    domain: ECCDomainParameters

    @property
    def mod(self) -> int:
        return self.domain.p

    @property
    def a(self) -> int:
        return self.domain.a

    @property
    def b(self) -> int:
        return self.domain.b

    @property
    def G(self) -> ECPoint:
        return self.domain.G

    @property
    def order(self) -> int:
        return self.domain.n

    @property
    def cofactor(self) -> int:
        return self.domain.h

    @abstractmethod
    def on_curve(self, point: Point) -> bool:
        pass

    @abstractmethod
    def add(self, P: Point, Q: Point) -> Point:
        pass

    def scalar_mul(self, P: Point, scalar: int) -> Point:
        # バイナリ法での実装
        R = ECPoint.INFINITY
        T = P
        while scalar != 0:
            if scalar & 1 == 1:
                R = self.add(T, R)
            T = self.add(T, T)
            scalar >>= 1
        return R


@dataclass(frozen=True)
class WeierstrassCurve(EllipticCurve):
    def __post_init__(self):
        assert self.on_curve(self.G)

    def _coordinate_on_curve(self, x: int, y: int) -> bool:
        return pow(y, 2, self.mod) == (x**3 + self.a * x + self.b) % self.mod

    def on_curve(self, point: Point) -> bool:
        if point == ECPoint.INFINITY:
            return False
        return self._coordinate_on_curve(point.x, point.y)

    def add(self, P: Point, Q: Point) -> Point:
        if P == ECPoint.INFINITY:
            return Q
        elif Q == ECPoint.INFINITY:
            return P
        if P.x == Q.x and (P.y + Q.y) % self.mod == 0:
            return ECPoint.INFINITY

        if P == Q:
            delta = ((3 * (P.x**2) + self.a) * pow(2 * P.y, -1, self.mod)) % self.mod
        else:
            delta = ((Q.y - P.y) * pow(Q.x - P.x, -1, self.mod)) % self.mod
        x = ((delta**2) - P.x - Q.x) % self.mod
        y = (delta * (P.x - x) - P.y) % self.mod
        return ECPoint(x, y)


@dataclass(frozen=True)
class MontgomeryCurve(EllipticCurve):
    def _coordinate_on_curve(self, x: int, y: int) -> bool:
        return (self.b * (y**2)) % self.mod == (x**3 + self.a * (x**2) + x) % self.mod

    def on_curve(self, point: Point) -> bool:
        if point == ECPoint.INFINITY:
            return False
        return self._coordinate_on_curve(point.x, point.y)

    def from_xCoordinate(self, x: int):
        assert x != 0
        y = root_mod(x**3 + self.a * (x**2) + x, self.mod)
        if self._coordinate_on_curve(x, y):
            return ECPoint(x, y)
        else:
            raise ValueError(f"x-coordinate {x} does not exist on this curve.")

    def add(self, P: Point, Q: Point) -> Point:
        if P == ECPoint.INFINITY:
            return Q
        elif Q == ECPoint.INFINITY:
            return P
        if P.x == Q.x and P.y == -Q.y:
            return ECPoint.INFINITY

        if P == Q:
            delta = (
                (3 * (P.x**2) + 2 * self.a * P.x + 1)
                * pow(2 * self.b * P.y, -1, self.mod)
            ) % self.mod
        else:
            delta = ((Q.y - P.y) * pow(Q.x - P.x, -1, self.mod)) % self.mod
        intercept = (P.y - delta * P.x) % self.mod
        x = (self.b * pow(delta, 2, self.mod)) - self.a - P.x - Q.x
        x %= self.mod
        y = -(delta * x + intercept) % self.mod
        return ECPoint(x, y)

    def mul_montgomery_ladder(self, x: int, scalar: int) -> int:
        # https://en.wikipedia.org/wiki/Elliptic_curve_point_multiplication#Constant_time_Montgomery_ladder
        x1, x2, z2, x3, z3 = x, 1, 0, x, 1
        swap = 0
        for i in reversed(range(255)):
            bit = (scalar >> i) & 1
            swap ^= bit
            x2, x3 = self._c_swap(swap, x2, x3)
            z2, z3 = self._c_swap(swap, z2, z3)
            swap = bit

            A = (x2 + z2) % self.mod
            AA = pow(A, 2, self.mod)
            B = (x2 - z2) % self.mod
            BB = pow(B, 2, self.mod)
            E = (AA - BB) % self.mod
            C = (x3 + z3) % self.mod
            D = (x3 - z3) % self.mod
            DA = (D * A) % self.mod
            CB = (C * B) % self.mod
            x3 = pow(DA + CB, 2, self.mod)
            z3 = (x1 * pow(DA - CB, 2, self.mod)) % self.mod
            x2 = (AA * BB) % self.mod
            a24 = (self.a - 2) // 4
            z2 = (E * (AA + a24 * E)) % self.mod
        return (x2 * pow(z2, self.mod - 2, self.mod)) % self.mod

    @classmethod
    def _c_swap(cls, swap, a: int, b: int) -> tuple[int, int]:
        dummy = (0 - swap) & (a ^ b)
        a ^= dummy
        b ^= dummy
        return a, b


# https://std.neuromancer.sk/secg/secp256r1
# https://std.neuromancer.sk/nist/P-256
_P_256_PARAM = ECCDomainParameters(
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=ECPoint(
        x=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        y=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=0x1,
    min_security_strength=112,
    max_security_strength=128,
)
P_256 = WeierstrassCurve(_P_256_PARAM)
SECP256R1 = P_256

# https://std.neuromancer.sk/nist/P-384
_P_384_PARAM = ECCDomainParameters(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    G=ECPoint(
        x=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        y=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    ),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    h=0x1,
)
P_384 = WeierstrassCurve(_P_384_PARAM)
SECP384R1 = P_384

# https://std.neuromancer.sk/nist/P-521
_P_521_PARAM = ECCDomainParameters(
    p=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
    a=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    G=ECPoint(
        x=0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        y=0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
    ),
    n=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    h=0x1,
)
P_521 = WeierstrassCurve(_P_521_PARAM)
SECP521R1 = P_521

# https://std.neuromancer.sk/other/Curve25519
_CURVE25519_PARAM = ECCDomainParameters(
    p=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED,
    a=0x76D06,
    b=0x01,
    G=ECPoint(
        x=0x09,
        y=0x20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9,
    ),
    n=0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED,
    h=0x08,
)
CURVE25519 = MontgomeryCurve(_CURVE25519_PARAM)

# https://std.neuromancer.sk/other/Curve448
_CURVE448_PARAM = ECCDomainParameters(
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
    a=0x262A6,
    b=0x01,
    G=ECPoint(
        x=0x05,
        y=0x7D235D1295F5B1F66C98AB6E58326FCECBAE5D34F55545D060F75DC28DF3F6EDB8027E2346430D211312C4B150677AF76FD7223D457B5B1A,
    ),
    n=0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3,
    h=0x04,
)
CURVE448 = MontgomeryCurve(_CURVE448_PARAM)


def main():
    G = P_256.G
    assert P_256.on_curve(G)
    Na = 0x1234FFFF
    Nb = 0xDEADBEEF
    Ka = P_256.scalar_mul(G, Na)
    Kb = P_256.scalar_mul(G, Nb)
    Sa = P_256.scalar_mul(Kb, Na)
    Sb = P_256.scalar_mul(Ka, Nb)
    assert Sa == Sb


if __name__ == "__main__":
    main()
