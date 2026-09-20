# refer: NIST FIPS 186-5 Appendix A. (https://doi.org/10.6028/NIST.FIPS.186-5)
from dataclasses import dataclass
from math import gcd, lcm

from crypto.rsa.key import RSAPrivateKey, RSAPublicKey
from Crypto.Util.number import getPrime


@dataclass(frozen=True)
class RSAKeyPair:
    public_key: RSAPublicKey
    private_key: RSAPrivateKey


def generate_rsa_key_pair(bit_length: int) -> RSAKeyPair:
    e = 65537
    while True:
        p = getPrime(bit_length // 2)
        q = getPrime(bit_length // 2)
        if gcd(p - 1, e) != 1 or gcd(q - 1, e) != 1:
            continue
        if (
            not 2 * pow(1 << (bit_length // 2 - 1), 2)
            <= pow(p, 2)
            <= pow((1 << (bit_length // 2)) - 1, 2)
        ):
            continue
        if (
            not 2 * pow(1 << (bit_length // 2 - 1), 2)
            <= pow(q, 2)
            <= pow((1 << (bit_length // 2)) - 1, 2)
        ):
            continue
        if abs(p - q) <= (1 << (bit_length // 2 - 100)):
            continue
        d = pow(e, -1, lcm(p - 1, q - 1))
        if not 1 << (bit_length // 2) < d < lcm(p - 1, q - 1):
            continue
        break
    n = p * q
    return RSAKeyPair(
        RSAPublicKey(n, e),
        RSAPrivateKey(n, d),
    )


def main():
    key_pair = generate_rsa_key_pair(256)
    print(key_pair)


if __name__ == "__main__":
    main()
