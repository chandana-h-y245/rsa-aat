#!/usr/bin/env python3
"""Reference Pollard p - 1 (stage 1) (mirrors atk_pollard_pm1 in src/attacks/factoring.c).

OWNER: Chandana H Y

For a prime p | N, if p - 1 divides M = prod over primes l <= B of l^floor(log_l B)
("p - 1 is B-powersmooth"), then a^M = 1 (mod p) by Fermat's little theorem, so
gcd(a^M - 1, N) is divisible by p.

Same steps as the C version, so results and iteration counts can be compared:
  - a^M is built one prime power at a time, with a gcd check every 128 prime powers
    and after the last one;
  - if a check returns N itself (q - 1 was covered in the same batch), the batch is
    replayed from the last checkpoint one prime and one factor l at a time;
  - if even that hits N, the next base (2, 3, 5, 7, 11) is tried;
  - if the whole bound gives gcd 1, another base would not help: stop.

pollard_pm1(n, bound) returns (status, factor, iterations):
    status  1  factor is a nontrivial factor of n (not necessarily the smaller one)
            0  no factor with this bound
           -1  n < 4, bound < 2 or bound > 2^24
    iterations = modular exponentiations by a prime (power), including replays

Usage:
    python3 ref/pollard_pm1.py 0x<n_hex> [bound]
    python3 ref/pollard_pm1.py --demo        (smooth p-1 key vs ordinary key)
    python3 ref/pollard_pm1.py --selftest
"""
import math
import random
import sys

from miller_rabin import is_probable_prime

MAX_BOUND = 1 << 24
BATCH = 128
BASES = (2, 3, 5, 7, 11)


def _primes_upto(bound):
    composite = bytearray(bound + 1)
    out = []
    for i in range(2, bound + 1):
        if not composite[i]:
            out.append(i)
            composite[i * i :: i] = b"\x01" * len(range(i * i, bound + 1, i))
    return out


def _check(a, n):
    """gcd(a - 1, n) and its kind: 0 trivial (1), 1 proper factor, 2 everything (n)."""
    g = math.gcd((a - 1) % n if a else n - 1, n)
    if g == 1:
        return g, 0
    return g, (2 if g == n else 1)


def pollard_pm1(n, bound=100_000):
    if n < 4 or bound < 2 or bound > MAX_BOUND:
        return (-1, 0, 0)
    if n % 2 == 0:
        return (1, 2, 0)
    primes = _primes_upto(bound)
    iters = 0

    for base in BASES:
        a = base % n
        g = math.gcd(a, n)
        if a != 0 and g not in (1, n):
            return (1, g, iters)  # the base itself shares a factor with n
        saved, saved_i = a, 0
        hit_n = False

        for i, l in enumerate(primes):
            pk = l
            while pk * l <= bound:
                pk *= l
            a = pow(a, pk, n)
            iters += 1
            if (i + 1) % BATCH != 0 and i + 1 != len(primes):
                continue
            g, kind = _check(a, n)
            if kind == 1:
                return (1, g, iters)
            if kind == 0:
                saved, saved_i = a, i + 1
                continue

            # kind == 2: replay this batch from the checkpoint, one factor l at a time
            a = saved
            for k in range(saved_i, i + 1):
                lk, pw = primes[k], primes[k]
                while True:
                    a = pow(a, lk, n)
                    iters += 1
                    g, kind = _check(a, n)
                    if kind == 1:
                        return (1, g, iters)
                    if kind == 2 or pw * lk > bound:
                        break
                    pw *= lk
                if kind == 2:
                    break
            hit_n = True
            break
        if not hit_n:
            break
    return (0, 0, iters)


def _random_prime(bits, rng):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p, rng=rng):
            return p


def smooth_prime(bits, bound, rng):
    """p with p - 1 = 2 * (distinct odd primes <= bound), like keygen's weak_smooth_pm1."""
    pool = _primes_upto(bound)[1:]  # odd primes
    while True:
        chosen = set()
        m = 2
        while m.bit_length() < bits and len(chosen) < len(pool):
            l = rng.choice(pool)
            if l not in chosen:
                chosen.add(l)
                m *= l
        p = m + 1
        if p.bit_length() == bits and is_probable_prime(p, rng=rng):
            return p


def _demo():
    rng = random.Random()
    B = 100_000
    p, q = smooth_prime(256, B, rng), _random_prime(256, rng)
    status, f, it = pollard_pm1(p * q, B)
    print(f"weak key  (p - 1 is {B}-smooth): status {status}, factor found: {f in (p, q)}, "
          f"{it} prime powers")
    p2 = _random_prime(256, rng)
    status, _, it = pollard_pm1(p2 * q, B)
    print(f"ordinary key (p - 1 has a large prime factor): status {status} after {it} prime powers")


def _selftest():
    rng = random.Random(2026)
    assert pollard_pm1(3)[0] == -1 and pollard_pm1(35, 1)[0] == -1
    assert pollard_pm1(35, MAX_BOUND + 1)[0] == -1
    assert pollard_pm1(10, 10)[:2] == (1, 2)
    for bits, B in ((64, 1000), (128, 5000), (256, 100_000)):
        p, q = smooth_prime(bits, B, rng), _random_prime(bits, rng)
        status, f, _ = pollard_pm1(p * q, B)
        assert status == 1 and f in (p, q), (bits, B)
    # both p - 1 and q - 1 smooth: exercises the replay
    ok = 0
    for _ in range(10):
        p, q = smooth_prime(64, 3000, rng), smooth_prime(64, 3000, rng)
        status, f, _ = pollard_pm1(p * q, 3000)
        assert status in (0, 1) and (status == 0 or f in (p, q))
        ok += status == 1
    assert ok >= 8, ok
    # neither smooth
    p, q = _random_prime(128, rng), _random_prime(128, rng)
    assert pollard_pm1(p * q, 20_000)[0] == 0
    print("pollard_pm1.py: selftest passed")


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
    bound = int(argv[1]) if len(argv) > 1 else 100_000
    status, f, it = pollard_pm1(n, bound)
    if status == 1:
        print(f"factor found after {it} prime powers:\np = {f:#x}\nq = {n // f:#x}")
    elif status == 0:
        print(f"no factor with bound {bound} ({it} prime powers)")
    else:
        print("invalid input (n < 4, bound < 2 or bound > 2^24)")
    return 0 if status == 1 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
