from crypto.hash import SHA256, SHA384
from crypto.hmac import HMAC

if __name__ == "__main__":
    sha384 = SHA384(
        "美鈴へ ネザーにいる時にベッドでねたらマジでルナセイメイビー　月村手毬".encode()
    )
    print(sha384.digest().hex())

    hmac = HMAC(SHA256, bytes.fromhex("C8D46CBF 65271FCC 60DB02E4 D7CC4BD8 75"))
    hmac.update(bytes.fromhex("063F0B6E 8960826C FBE35EBD B01B47EA"))
    assert hmac.digest()[:16] == bytes.fromhex("6B800744 B38D0A9F 2B9D64C5 82F7D6D9")

    hmac = HMAC(
        SHA384,
        bytes.fromhex("""
D122EA65 7D8E3D5C 5B69C9FE 4AB7368D
508E500C 3EA2E528 D346547A 72987086
C97668B7 C139058A 3F454144 832FF7FF
31FFD48F 25936E3A
    """),
    )
    hmac.update(bytes.fromhex("3933069E 5E5A5BB0 AAB68C3C 1F9FCAF7"))
    assert hmac.digest()[:10] == bytes.fromhex("7DD24D9A E7A9D82E A6CA")
