#!/usr/bin/env python3
"""Reference Hastad broadcast attack (mirrors atk_hastad in src/attacks/protocol.c).

OWNER: Kushal Kn (written on his behalf while he was unavailable)

The same message m is sent with e = 3 to three people with pairwise-coprime moduli
n0, n1, n2. Since m < every ni, m^3 < n0*n1*n2, so the Chinese Remainder Theorem gives
m^3 exactly (no modular wrap-around) and an integer cube root gives m.

Randomized padding defeats it: each person receives a different padded message, so the
CRT value is not a perfect cube.

hastad(c, n) returns (status, m):
    status  1  m recovered (exact cube root)
            0  the CRT value is not a perfect cube (e.g. padded messages)
           -1  the moduli are not pairwise coprime

Usage:
    python3 ref/hastad.py --demo
    python3 ref/hastad.py --selftest
"""
import math
import random
import sys

from miller_rabin import is_probable_prime


def icbrt(x):
    """Floor of the cube root of a non-negative integer (exact, integer Newton)."""
    if x < 2:
        return x
    r = 1 << ((x.bit_length() + 2) // 3)  # >= cube root
    while True:
        s = (2 * r + x // (r * r)) // 3
        if s >= r:
            return r
        r = s


def hastad(c, n):
    for i in range(3):
        for j in range(i + 1, 3):
            if math.gcd(n[i], n[j]) != 1:
                return (-1, 0)
    N = n[0] * n[1] * n[2]
    x = 0
    for ci, ni in zip(c, n):
        Ni = N // ni
        yi = pow(Ni, -1, ni)
        x += (ci * yi % ni) * Ni  # reduce before multiplying, as in the C code
    x %= N
    m = icbrt(x)
    return (1, m) if m ** 3 == x else (0, 0)


def _keypair_e3(bits, rng):
    """RSA modulus with e = 3 valid (3 does not divide p-1 or q-1)."""
    def prime(b):
        while True:
            p = rng.getrandbits(b) | (1 << (b - 1)) | 1
            if p % 3 == 2 and is_probable_prime(p, rng=rng):
                return p
    return prime(bits // 2) * prime(bits - bits // 2)


def _pad(m_bytes, k, rng):
    """00 02 <nonzero random> 00 <m>  (same layout as rsa_pad)."""
    ps = bytes(rng.randrange(1, 256) for _ in range(k - 3 - len(m_bytes)))
    return int.from_bytes(b"\x00\x02" + ps + b"\x00" + m_bytes, "big")


def _demo():
    rng = random.Random()
    secret = b"attack at dawn"
    m = int.from_bytes(secret, "big")
    n = [_keypair_e3(512, rng) for _ in range(3)]
    c = [pow(m, 3, ni) for ni in n]
    status, rec = hastad(c, n)
    text = rec.to_bytes((rec.bit_length() + 7) // 8, "big").decode(errors="replace") if status == 1 else "-"
    print(f"no padding : status {status}, recovered {text!r}")
    c = [pow(_pad(secret, 64, rng), 3, ni) for ni in n]
    status, _ = hastad(c, n)
    print(f"with padding: status {status} (cube root not exact: nothing recovered)")


def _selftest():
    rng = random.Random(2026)
    assert icbrt(0) == 0 and icbrt(26) == 2 and icbrt(27) == 3 and icbrt(10**30) == 10**10
    for x in range(1, 3000):
        assert icbrt(x ** 3) == x and icbrt(x ** 3 - 1) == x - 1
    for bits in (256, 512, 1024):
        n = [_keypair_e3(bits, rng) for _ in range(3)]
        m = rng.getrandbits(bits - 8)
        assert hastad([pow(m, 3, ni) for ni in n], n) == (1, m)
        msgs = [rng.getrandbits(bits - 8) for _ in range(3)]  # what padding does
        assert hastad([pow(mi, 3, ni) for mi, ni in zip(msgs, n)], n)[0] == 0
    n = [_keypair_e3(256, rng)] * 2 + [_keypair_e3(256, rng)]
    assert hastad([1, 1, 1], n)[0] == -1
    print("hastad.py: selftest passed")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[0] == "--selftest":
        _selftest()
        return 0
    if argv[0] == "--demo":
        _demo()
        return 0
    print(__doc__.strip())
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
