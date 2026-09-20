# refer: NIST SP 800-56A §5.6.1.2 (https://doi.org/10.6028/nist.sp.800-56ar3)
import secrets
from dataclasses import dataclass
from enum import Enum, auto

from crypto.ecc.curve import P_256, EllipticCurve
from crypto.ecc.key import ECPrivateKey, ECPublicKey
from crypto.ecc.point import ECPoint


@dataclass(frozen=True)
class ECCKeyPair:
    public_key: ECPublicKey
    private_key: ECPrivateKey


class ECCKeyPairGenerationStatus(Enum):
    SUCCESS = auto()
    ERROR = auto()


def generate_key_pair_using_extra_random_bits(curve: EllipticCurve) -> ECCKeyPair:
    # s = curve.domain.max_security_strength
    L = curve.domain.n.bit_length() + 64
    c = secrets.randbits(L)
    d = (c % (curve.domain.n - 1)) + 1
    Q = curve.scalar_mul(curve.G, d)
    assert isinstance(Q, ECPoint)
    return ECCKeyPair(ECPublicKey(Q, curve), ECPrivateKey(d, curve))


def generate_key_pair_by_testing_candidates(curve: EllipticCurve) -> ECCKeyPair:
    # s = curve.domain.max_security_strength
    L = curve.domain.n.bit_length()
    c = secrets.randbits(L)
    while c > curve.domain.n - 2:
        c = secrets.randbits(L)
    d = c + 1
    Q = curve.scalar_mul(curve.G, d)
    assert isinstance(Q, ECPoint)
    return ECCKeyPair(ECPublicKey(Q, curve), ECPrivateKey(d, curve))


def main():
    print(generate_key_pair_using_extra_random_bits(P_256))
    print(generate_key_pair_by_testing_candidates(P_256))


if __name__ == "__main__":
    main()
