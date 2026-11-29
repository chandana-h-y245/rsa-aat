#!/usr/bin/env python3
"""Reference Pollard's rho, Brent's variant (mirrors atk_pollard_rho in src/attacks/factoring.c).

OWNER: Chandana H Y

"Direct factoring" of small RSA keys. The walk y -> f(y) mod p enters a cycle after
about sqrt(p) steps (birthday paradox); gcd(|x - y|, n) then reveals p. Brent's cycle
detection (BIT 20, 1980) compares against checkpoints at powers of two and multiplies
128 differences together per gcd. Cost grows with the SMALLER prime: about sqrt(p)
steps, so every 16 extra bits of n mean about 16x more work.

Same steps as the C version, so results and step counts can be compared:
  - f(y) = y*y*R^-1 + c (mod n), i.e. one Montgomery multiply with R = 2^(32*limbs);
    this is still a polynomial map mod p, which is all rho needs;
  - start y = 2, constants c = 1, 2, ..., 32;
  - if a batch gcd is n, replay it one step at a time; if still n, next c.

pollard_rho(n, max_iter) returns (status, factor, steps):
    status  1  factor is a nontrivial factor of n
            0  n is (probably) prime, or nothing found within max_iter steps
           -1  n < 4
    steps = polynomial steps, including replays (0 for even n, which gives factor 2)

Usage:
    python3 ref/pollard_rho.py 0x<n_hex> [max_iter]
    python3 ref/pollard_rho.py --demo        (time to factor growing key sizes)
    python3 ref/pollard_rho.py --selftest
"""
import math
import random
import sys
import time

from miller_rabin import is_probable_prime

BATCH = 128
MAX_C = 32


def pollard_rho(n, max_iter=10**12):
    if n < 4:
        return (-1, 0, 0)
    if n % 2 == 0:
        return (1, 2, 0)
    if is_probable_prime(n):
        return (0, 0, 0)

    limbs = (n.bit_length() + 31) // 32
    r_inv = pow(1 << (32 * limbs), -1, n)

    def mont(a, b):
        return a * b * r_inv % n

    steps = 0
    for cv in range(1, MAX_C + 1):
        if steps >= max_iter:
            break
        c = cv % n
        y, q, g, r = 2, 1, 1, 1
        x = ys = y
        while g == 1 and steps < max_iter:
            x = y
            i = 0
            while i < r and steps < max_iter:
                y = (mont(y, y) + c) % n
                steps += 1
                i += 1
            k = 0
            while k < r and g == 1 and steps < max_iter:
                ys = y
                lim = min(BATCH, r - k)
                i = 0
                while i < lim and steps < max_iter:
                    y = (mont(y, y) + c) % n
                    steps += 1
                    q = mont(q, abs(x - y))
                    i += 1
                g = math.gcd(q, n)
                k += BATCH
            r *= 2

        if g == n:
            while True:  # replay the batch one step at a time
                ys = (mont(ys, ys) + c) % n
                steps += 1
                g = math.gcd(abs(x - ys), n)
                if not (g == 1 and steps < max_iter):
                    break
        if g not in (1, n):
            return (1, g, steps)
    return (0, 0, steps)


def _random_prime(bits, rng):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p, rng=rng):
            return p


def _demo():
    rng = random.Random()
    print("Direct factoring with Pollard's rho (Python timings; the C version is faster):")
    for bits in (32, 48, 64, 72):
        p, q = _random_prime(bits // 2, rng), _random_prime(bits // 2, rng)
        t0 = time.perf_counter()
        status, f, steps = pollard_rho(p * q)
        dt = time.perf_counter() - t0
        print(f"  {bits:3d}-bit n: status {status}, factor correct: {f in (p, q)}, "
              f"{steps:>9,} steps, {dt:7.3f} s")
    print("  every +16 bits of n ~ 16x the work; a 2048-bit key is far out of reach")


def _selftest():
    rng = random.Random(2026)
    assert pollard_rho(3)[0] == -1 and pollard_rho(0)[0] == -1
    assert pollard_rho(10) == (1, 2, 0)
    assert pollard_rho(2**61 - 1) == (0, 0, 0)            # prime
    assert pollard_rho(15)[0] == 1 and pollard_rho(9)[1] == 3
    for bits in (8, 16, 24):
        for _ in range(10):
            p, q = _random_prime(bits, rng), _random_prime(bits, rng)
            status, f, _ = pollard_rho(p * q)
            assert status == 1 and (p * q) % f == 0 and 1 < f < p * q, (p, q)
    p = _random_prime(20, rng)
    assert pollard_rho(p * p)[1] == p                    # prime square
    big = _random_prime(20, rng) * _random_prime(300, rng)
    assert pollard_rho(big)[0] == 1                      # small factor in a big n
    p, q = _random_prime(40, rng), _random_prime(40, rng)
    assert pollard_rho(p * q, 1000) == (0, 0, 1000)      # step limit
    print("pollard_rho.py: selftest passed")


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
    max_iter = int(argv[1]) if len(argv) > 1 else 10**12
    status, f, steps = pollard_rho(n, max_iter)
    if status == 1:
        print(f"factor found after {steps:,} steps:\np = {f:#x}\nq = {n // f:#x}")
    elif status == 0:
        print(f"no factor found ({steps:,} steps; n may be prime)")
    else:
        print("invalid input (n < 4)")
    return 0 if status == 1 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
