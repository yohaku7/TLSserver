# refer: RFC5869 (https://www.rfc-editor.org/info/rfc5869/)
import math

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC

__all__ = ["HKDF"]


class HKDF:
    @staticmethod
    def extract(salt: bytes, ikm: bytes, hash_algorithm: hashes.HashAlgorithm):
        hmac = HMAC(salt, hash_algorithm)
        hmac.update(ikm)
        return hmac.finalize()

    @staticmethod
    def expand(
        prk: bytes, info: bytes, length: int, hash_algorithm: hashes.HashAlgorithm
    ) -> bytes:
        # RFC5869 §2.3
        def _T(_n: int):
            if _n == 0:
                return b""
            else:
                hmac = HMAC(prk, hash_algorithm)
                hmac.update(_T(_n - 1) + info + _n.to_bytes())
                return hmac.finalize()

        N = math.ceil(length / hash_algorithm.digest_size)
        T = b""
        for n in range(1, N + 1):
            T += _T(n)
        return T[:length]
