# refer: NIST SP 800-56A Appendix C (https://doi.org/10.6028/nist.sp.800-56ar3)
# refer: SEC 1 v2.0 §2.3.6 (https://www.secg.org/sec1-v2.pdf)


def integer_to_bytes(C: int, n: int) -> bytes:
    assert (1 << (8 * n)) > C
    return C.to_bytes(n, "big")


def field_element_to_bytes(element: int, q: int) -> bytes:
    # q は奇素数であると仮定する。
    assert 0 <= element <= q - 1
    n = (q.bit_length() + 7) // 8
    return integer_to_bytes(element, n)


def bytes_to_field_element(data: bytes, q: int) -> int:
    # q は奇素数であると仮定する。
    a = int.from_bytes(data, "big")
    assert 0 <= a <= q - 1
    return a
