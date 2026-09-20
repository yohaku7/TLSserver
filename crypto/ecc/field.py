import math


def legendre(a, p) -> int:
    assert p != 2
    if math.gcd(a, p) != 1:
        return 0
    res = pow(a, (p - 1) // 2, p)
    if p - res == 1:
        return -1
    else:
        return 1


def root_mod(a: int, p: int) -> int:
    a %= p
    if p % 8 in (3, 7):
        return pow(a, (p + 1) // 4, p)
    elif p % 8 == 5:
        res = pow(a, (p + 3) // 8, p)
        if res**2 != a:
            return (res * pow(2, (p - 1) // 4, p)) % p
        return res
    elif p % 8 == 1:
        Q = p - 1
        S = 0
        while Q % 2 == 0:
            Q //= 2
            S += 1
        z = 2
        while legendre(z, p) != -1:
            z += 1
        M = S
        c = pow(z, Q, p)
        t = pow(a, Q, p)
        R = pow(a, (Q + 1) // 2, p)
        while True:
            if t == 0:
                return 0
            elif t == 1:
                return R
            i = 1
            while pow(t, pow(2, i), p) != 1:
                i += 1
            assert 0 < i < M
            b = pow(c, pow(2, M - i - 1, p), p)
            M = i
            c = (b**2) % p
            t = (t * (b**2)) % p
            R = (R * b) % p
