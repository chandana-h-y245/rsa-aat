#!/usr/bin/env python3
"""Reference Miller-Rabin primality test (mirrors rsa_is_probable_prime in src/keygen/keygen.c).

OWNER: Chandana H Y

Same steps as the C version, so the two can be compared directly:
  1. n <= 2^32: exact answer by trial division.
  2. Trial division by every prime below 2000 (rejects most random candidates cheaply).
  3. `rounds` Miller-Rabin rounds with random bases a in [2, n-2].
     A composite survives one round with probability <= 1/4, so 40 rounds give <= 2^-80.

Returns 1 = probably prime, 0 = composite (the C version also returns -1 on a
randomness failure, which cannot happen here).

Usage:
    python3 ref/miller_rabin.py 561 1000003 0xffffffffffffffc5
    python3 ref/miller_rabin.py --selftest
"""
import random
import sys

SMALL_PRIME_LIMIT = 2000
DEFAULT_ROUNDS = 40


def _sieve(limit):
    composite = bytearray(limit + 1)
    primes = []
    for i in range(2, limit + 1):
        if not composite[i]:
            primes.append(i)
            composite[i * i :: i] = b"\x01" * len(range(i * i, limit + 1, i))
    return primes


SMALL_PRIMES = _sieve(SMALL_PRIME_LIMIT)


def is_probable_prime(n, rounds=DEFAULT_ROUNDS, rng=None):
    """1 if n is probably prime, 0 if composite. rounds <= 0 means 40."""
    if rounds <= 0:
        rounds = DEFAULT_ROUNDS
    rng = rng or random.SystemRandom()

    if n.bit_length() <= 32:
        if n < 2:
            return 0
        d = 2
        while d * d <= n:
            if n % d == 0:
                return 0
            d += 1
        return 1

    for p in SMALL_PRIMES:
        if n % p == 0:
            return 0  # n > 2^32, so n is not p itself

    # n - 1 = 2^s * d with d odd
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = rng.randrange(2, n - 1)  # [2, n-2]
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(1, s):
            x = x * x % n
            if x == n - 1:
                break
            if x == 1:
                return 0  # nontrivial square root of 1
        else:
            return 0  # a is a witness: n is composite
    return 1


def _selftest():
    rng = random.Random(2026)
    # exact for small n
    for v in range(3000):
        expected = int(v >= 2 and all(v % p for p in range(2, int(v**0.5) + 1)))
        assert is_probable_prime(v, rng=rng) == expected, v
    # Carmichael numbers and strong pseudoprimes to small bases
    for c in (561, 1105, 1729, 2047, 3277, 4033, 25326001, 3215031751,
              3825123056546413051, 318665857834031151167461, 3317044064679887385961981):
        assert is_probable_prime(c, rng=rng) == 0, c
    # known primes
    for p in (2**31 - 1, 2**61 - 1, 2**89 - 1, 2**127 - 1, 2**521 - 1):
        assert is_probable_prime(p, rng=rng) == 1, p
    # products and squares of known primes
    assert is_probable_prime((2**61 - 1) * (2**89 - 1), rng=rng) == 0
    assert is_probable_prime((2**127 - 1) ** 2, rng=rng) == 0
    print("miller_rabin.py: selftest passed")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    if argv[0] == "--selftest":
        _selftest()
        return 0
    for arg in argv:
        n = int(arg, 0)
        print(f"{arg}: {'probably prime' if is_probable_prime(n) else 'composite'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
