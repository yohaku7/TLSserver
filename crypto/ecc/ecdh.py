# refer: NIST SP 800-56A §5.7.1.2 (https://doi.org/10.6028/nist.sp.800-56ar3)
from crypto.ecc.conversion import field_element_to_bytes
from crypto.ecc.curve import P_256, EllipticCurve
from crypto.ecc.key import ECPrivateKey, ECPublicKey
from crypto.ecc.point import ECPoint, InfinityPoint


def ecc_cdh_primitive(curve: EllipticCurve, d_A: int, Q_B: ECPoint) -> bytes:
    P = curve.scalar_mul(Q_B, curve.domain.h * d_A)
    if isinstance(P, InfinityPoint):
        del P
        raise ValueError("ECC CDH Primitive P resulted in INFINITY point.")
    z = P.x
    Z = field_element_to_bytes(z, curve.domain.p)
    del P
    del z
    return Z


def ecdh(private_key: ECPrivateKey, public_key: ECPublicKey) -> bytes:
    assert private_key.curve == public_key.curve
    d_A = private_key.scalar
    Q_B = public_key.point
    return ecc_cdh_primitive(private_key.curve, d_A, Q_B)


def main():
    Q_B = ECPoint(
        x=0x700C48F77F56584C5CC632CA65640DB91B6BACCE3A4DF6B42CE7CC838833D287,
        y=0xDB71E509E3FD9B060DDB20BA5C51DCC5948D46FBF640DFE0441782CAB85FA4AC,
    )
    d_A = 0x7D7DC5F71EB29DDAF80D6214632EEAE03D9058AF1FB6D22ED80BADB62BC1A534
    Q_A = ECPoint(
        x=0xEAD218590119E8876B29146FF89CA61770C4EDBBF97D38CE385ED281D8A6B230,
        y=0x28AF61281FD35E2FA7002523ACC85A429CB06EE6648325389F59EDFCE1405141,
    )
    assert P_256.scalar_mul(P_256.G, d_A) == Q_A
    Z = bytes.fromhex(
        "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b"
    )
    real_Z = ecc_cdh_primitive(P_256, d_A, Q_B)
    assert real_Z == Z


if __name__ == "__main__":
    main()
