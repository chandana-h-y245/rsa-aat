#!/usr/bin/env python3
"""Reference common-modulus attack (mirrors atk_common_modulus in src/attacks/protocol.c).

OWNER: Kushal Kn (written on his behalf while he was unavailable)

The same message m is encrypted under one modulus n with two public exponents e1, e2
where gcd(e1, e2) = 1. Extended Euclid gives a, b with a*e1 + b*e2 = 1, so

    c1^a * c2^b = m^(a*e1 + b*e2) = m   (mod n).

One of a, b is negative; a negative exponent means using the modular inverse of that
ciphertext. Countermeasure: never share a modulus between users.

common_modulus(c1, c2, n, e1, e2) returns (status, m):
    status  1  m computed
            0  gcd(e1, e2) != 1 (attack does not apply)
           -1  bad input (n, e1 or e2 is 0), or a ciphertext is not invertible mod n

Usage:
    python3 ref/common_modulus.py --demo
    python3 ref/common_modulus.py --selftest
"""
import math
import random
import sys

from miller_rabin import is_probable_prime


def egcd(a, b):
    """(g, x, y) with a*x + b*y = g = gcd(a, b) (same recurrence as bn_egcd)."""
    r0, r1, s0, s1, t0, t1 = a, b, 1, 0, 0, 1
    while r1:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        s0, s1 = s1, s0 - q * s1
        t0, t1 = t1, t0 - q * t1
    return r0, s0, t0


def common_modulus(c1, c2, n, e1, e2):
    if n == 0 or e1 == 0 or e2 == 0:
        return (-1, 0)
    g, a, b = egcd(e1, e2)
    if g != 1:
        return (0, 0)
    try:
        b1 = pow(c1, -1, n) if a < 0 else c1
        b2 = pow(c2, -1, n) if b < 0 else c2
    except ValueError:
        return (-1, 0)
    return (1, pow(b1, abs(a), n) * pow(b2, abs(b), n) % n)


def _modulus(bits, rng):
    def prime(b):
        while True:
            p = rng.getrandbits(b) | (1 << (b - 1)) | 1
            if is_probable_prime(p, rng=rng):
                return p
    return prime(bits // 2) * prime(bits - bits // 2)


def _demo():
    rng = random.Random()
    secret = b"attack at dawn"
    m = int.from_bytes(secret, "big")
    n = _modulus(512, rng)
    e1, e2 = 65537, 65539
    status, rec = common_modulus(pow(m, e1, n), pow(m, e2, n), n, e1, e2)
    text = rec.to_bytes((rec.bit_length() + 7) // 8, "big").decode(errors="replace")
    print(f"shared N, e1 = {e1}, e2 = {e2}: status {status}, recovered {text!r}")
    n2 = _modulus(512, rng)
    status, rec = common_modulus(pow(m, e1, n), pow(m, e2, n2), n, e1, e2)
    print(f"different moduli: recovered m? {rec == m} (the attack only gives garbage)")


def _selftest():
    rng = random.Random(2026)
    for a, b in ((65537, 65539), (3, 5), (17, 65537), (240, 46), (12, 18)):
        g, x, y = egcd(a, b)
        assert g == math.gcd(a, b) and a * x + b * y == g
    pairs = ((65537, 65539), (65539, 65537), (3, 65537), (65537, 17), (5, 7))
    for bits in (256, 512, 1024):
        n = _modulus(bits, rng)
        for e1, e2 in pairs:
            m = rng.randrange(2, n)
            if math.gcd(m, n) != 1:
                continue
            assert common_modulus(pow(m, e1, n), pow(m, e2, n), n, e1, e2) == (1, m), (e1, e2)
    n = _modulus(256, rng)
    assert common_modulus(5, 7, n, 3, 9) == (0, 0)
    assert common_modulus(5, 7, 0, 3, 5)[0] == -1
    print("common_modulus.py: selftest passed")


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
