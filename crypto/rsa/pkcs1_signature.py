# refer: RFC 8017 (https://www.rfc-editor.org/info/rfc8017/)
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hashes import HashAlgorithm

from crypto.rsa.key import RSAPrivateKey, RSAPublicKey
from crypto.rsa.primitives import rsa_signature_primitive, rsa_verification_primitive

__all__ = [
    "mgf1",
    "emsa_pss_encode",
    "emsa_pss_verify",
    "rsa_ssa_pss_sign",
    "rsa_ssa_pss_verify",
    "RSASignature",
]


@dataclass(frozen=True)
class RSASignature:
    sign: bytes


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(f"lengths not match. a: {len(a)}, b: {len(b)}")
    return bytes(x ^ y for x, y in zip(a, b))


def mgf1(mgfSeed: bytes, maskLen: int, hash_algorithm: HashAlgorithm) -> bytes:
    if maskLen > 1 << 32:
        raise ValueError("mask too long")
    hLen = hash_algorithm.digest_size
    T = b""
    for i in range((maskLen + hLen - 1) // hLen):
        C = i.to_bytes(4, "big")
        T += hashes.Hash.hash(hash_algorithm, mgfSeed + C)
    return T[:maskLen]


def emsa_pss_encode(
    message: bytes, hash_algorithm: HashAlgorithm, emBits: int, *, sLen: int = 0
) -> bytes:
    emLen = (emBits + 7) // 8
    mHash = hashes.Hash.hash(hash_algorithm, message)
    if emLen < hash_algorithm.digest_size + sLen + 2:
        raise ValueError("encoding error")
    salt = secrets.token_bytes(sLen)
    M_dash = b"\x00" * 8 + mHash + salt
    H = hashes.Hash.hash(hash_algorithm, M_dash)
    PS = b"\x00" * (emLen - sLen - hash_algorithm.digest_size - 2)
    DB = PS + b"\x01" + salt
    dbMask = mgf1(H, emLen - hash_algorithm.digest_size - 1, hash_algorithm)
    maskedDB = xor_bytes(DB, dbMask)
    maskedDB = bytes([maskedDB[0] & (0xFF >> (8 * emLen - emBits))]) + maskedDB[1:]
    EM = maskedDB + H + b"\xbc"
    return EM


def emsa_pss_verify(
    message: bytes,
    EM: bytes,
    hash_algorithm: HashAlgorithm,
    emBits: int,
    *,
    sLen: int = 0,
) -> bool:
    emLen = (emBits + 7) // 8
    hLen = hash_algorithm.digest_size
    mHash = hashes.Hash.hash(hash_algorithm, message)
    if emLen < hLen + sLen + 2:
        return False
    if EM[-1] != 0xBC:
        return False
    maskedDB = EM[: emLen - hLen - 1]
    H = EM[emLen - hLen - 1 : emLen - 1]
    if maskedDB[0] >> (8 - (8 * emLen - emBits)) != 0:
        return False
    dbMask = mgf1(H, emLen - hLen - 1, hash_algorithm)
    DB = xor_bytes(maskedDB, dbMask)
    DB = bytes([DB[0] & (0xFF >> (8 * emLen - emBits))]) + DB[1:]
    if DB[emLen - hLen - sLen - 3] != 0:
        return False
    if DB[emLen - hLen - sLen - 2] != 0x01:
        return False
    salt = DB[-sLen:] if sLen else b""
    M_dash = b"\x00" * 8 + mHash + salt
    H_dash = hashes.Hash.hash(hash_algorithm, M_dash)
    return H == H_dash


def rsa_ssa_pss_sign(
    private_key: RSAPrivateKey,
    message: bytes,
    hash_algorithm: HashAlgorithm,
    *,
    salt_length: int,
) -> RSASignature:
    k = (private_key.modulus.bit_length() + 7) // 8
    EM = emsa_pss_encode(
        message, hash_algorithm, private_key.modulus.bit_length() - 1, sLen=salt_length
    )
    m = int.from_bytes(EM, "big")
    s = rsa_signature_primitive(private_key, m)
    S = s.to_bytes(k, "big")
    return RSASignature(S)


def rsa_ssa_pss_verify(
    public_key: RSAPublicKey,
    message: bytes,
    signature: RSASignature,
    hash_algorithm: HashAlgorithm,
    *,
    salt_length: int,
) -> bool:
    signature = signature.sign
    k = (public_key.modulus.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    try:
        m = rsa_verification_primitive(public_key, s)
    except ValueError:
        return False
    # refer: RFC8017 §8.1.2
    # Note that emLen will be one less than k if modBits - 1 is divisible by 8 and equal to k otherwise.
    # If I2OSP outputs "integer too large", output "invalid signature" and stop.
    emLen = (public_key.modulus.bit_length() + 6) // 8
    try:
        EM = m.to_bytes(emLen, "big")
    except OverflowError:
        return False
    result = emsa_pss_verify(
        message,
        EM,
        hash_algorithm,
        public_key.modulus.bit_length() - 1,
        sLen=salt_length,
    )
    return result
