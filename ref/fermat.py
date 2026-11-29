#!/usr/bin/env python3
"""Reference Fermat factorisation (mirrors atk_fermat in src/attacks/factoring.c).

OWNER: Chandana H Y

N = a^2 - b^2 = (a + b)(a - b). Start at a = ceil(sqrt(N)) and step a by 1 until
a^2 - N is a perfect square b^2. If p and q are close, a = (p + q)/2 is reached
after about (p - q)^2 / (8 sqrt(N)) steps, so a tiny gap factors at once.

fermat(n, max_iter) returns (status, p, q, iterations) with the same meaning as C:
    status  1  factored, p >= q > 1, p * q == n
            0  no factor within max_iter steps, or n is prime (only n = n * 1)
           -1  n < 3
    iterations = number of values of a tried (0 for even n, which gives p = n/2, q = 2)

Usage:
    python3 ref/fermat.py 0x<n_hex> [max_iter]
    python3 ref/fermat.py --demo        (weak close-p,q key vs well-spaced key)
    python3 ref/fermat.py --selftest
"""
import math
import random
import sys

from miller_rabin import is_probable_prime


def fermat(n, max_iter=1_000_000):
    if n < 3:
        return (-1, 0, 0, 0)
    if n % 2 == 0:
        return (1, n // 2, 2, 0)
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    b2 = a * a - n
    for it in range(max_iter):
        b = math.isqrt(b2)
        if b * b == b2:
            if a - b == 1:
                return (0, 0, 0, it + 1)  # trivial: n is prime
            return (1, a + b, a - b, it + 1)
        b2 += 2 * a + 1  # (a+1)^2 - n
        a += 1
    return (0, 0, 0, max_iter)


def _random_prime(bits, rng):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p, rng=rng):
            return p


def _next_prime(x, rng):
    x |= 1
    while not is_probable_prime(x, rng=rng):
        x += 2
    return x


def _demo():
    rng = random.Random()
    p = _random_prime(256, rng)
    q = _next_prime(p + 2, rng)
    status, f1, f2, it = fermat(p * q)
    print(f"weak key  (q = next prime after p, |p-q| = {abs(p - q)}):")
    print(f"  status {status}, factored in {it} step(s), factors correct: {set((f1, f2)) == {p, q}}")
    q2 = _random_prime(256, rng)
    status, _, _, it = fermat(p * q2, 1_000_000)
    print(f"hardened-like key (independent p, q, |p-q| ~ 2^{abs(p - q2).bit_length()}):")
    print(f"  status {status} after {it} steps (not factored)")


def _selftest():
    rng = random.Random(2026)
    assert fermat(2)[0] == -1 and fermat(1)[0] == -1
    assert fermat(10) == (1, 5, 2, 0)
    assert fermat(97)[0] == 0                     # prime
    assert fermat(5 * 7) == (1, 7, 5, 1)
    assert fermat(101 * 101)[:3] == (1, 101, 101)  # perfect square
    for bits in (32, 64, 128, 256, 512):
        p = _random_prime(bits, rng)
        q = _next_prime(p + 2, rng)
        status, f1, f2, it = fermat(p * q)
        assert status == 1 and {f1, f2} == {p, q} and it <= 2, (bits, it)
    p, q = _random_prime(128, rng), _random_prime(128, rng)
    assert fermat(p * q, 1000)[0] == 0
    assert fermat(p * q, 0) == (0, 0, 0, 0)
    print("fermat.py: selftest passed")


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
    n = int(argv[0], 0)
    max_iter = int(argv[1]) if len(argv) > 1 else 1_000_000
    status, p, q, it = fermat(n, max_iter)
    if status == 1:
        print(f"factored after {it} step(s):\np = {p:#x}\nq = {q:#x}")
    elif status == 0:
        print(f"no factor found in {it} step(s)")
    else:
        print("invalid input (n < 3)")
    return 0 if status == 1 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
