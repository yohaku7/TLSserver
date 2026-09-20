# refer: NIST FIPS 186-5 §6.3, §6.4 (https://doi.org/10.6028/NIST.FIPS.186-5)
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hashes import HashAlgorithm

from crypto import asn1
from crypto.ecc.key import ECPrivateKey, ECPublicKey
from crypto.ecc.point import InfinityPoint

__all__ = [
    "ECDSASignature",
    "sign",
    "verify",
    "generate_k_using_extra_random_bits",
]


@dataclass(frozen=True)
class ECDSASignature:
    r: int
    s: int

    def encode(self) -> bytes:
        return asn1.Sequence.encode(
            [
                asn1.Integer(self.r),
                asn1.Integer(self.s),
            ]
        )


def generate_k_using_extra_random_bits(n: int, threshold: int = 64) -> int:
    N = n.bit_length()
    assert N >= 224
    if threshold < 64:
        raise ValueError("invalid threshold value")
    k = secrets.randbits(N + threshold)
    k = (k % (n - 1)) + 1
    return k


def sign(
    private_key: ECPrivateKey, msg: bytes, hash_algorithm: HashAlgorithm
) -> ECDSASignature:
    # 楕円曲線は奇素数体上にあると仮定する。
    n = private_key.curve.domain.n
    hash_len = hash_algorithm.digest_size * 8
    H = hashes.Hash.hash(hash_algorithm, msg)
    if n.bit_length() >= hash_len:
        e = int.from_bytes(H, "big")
    else:
        e = int.from_bytes(H, "big")
        e >>= hash_len - n.bit_length()
    while True:
        k = generate_k_using_extra_random_bits(n)
        k_inv = pow(k, -1, n)
        R = private_key.curve.scalar_mul(private_key.curve.G, k)
        r = R.x % n
        s = (k_inv * (e + r * private_key.scalar)) % n
        del k, k_inv
        if r != 0 and s != 0:
            break
    return ECDSASignature(r, s)


def verify(
    public_key: ECPublicKey,
    msg: bytes,
    signature: ECDSASignature,
    hash_algorithm: HashAlgorithm,
) -> bool:
    # 楕円曲線は奇素数体上にあると仮定する。
    n = public_key.curve.domain.n
    hash_len = hash_algorithm.digest_size * 8
    if (not 1 <= signature.r <= n - 1) or (not 1 <= signature.s <= n - 1):
        return False
    H = hashes.Hash.hash(hash_algorithm, msg)
    if n.bit_length() >= hash_len:
        e = int.from_bytes(H, "big")
    else:
        e = int.from_bytes(H, "big")
        e >>= hash_len - n.bit_length()
    s_inv = pow(signature.s, -1, n)
    u = (e * s_inv) % n
    v = (signature.r * s_inv) % n
    R1 = public_key.curve.add(
        public_key.curve.scalar_mul(public_key.curve.G, u),
        public_key.curve.scalar_mul(public_key.point, v),
    )
    if isinstance(R1, InfinityPoint):
        return False
    r1 = R1.x % n
    return r1 == signature.r
