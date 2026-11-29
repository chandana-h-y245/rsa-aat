#!/usr/bin/env python3
"""Reference implementation of RSA weak-key checker (mirrors src/rsa/keycheck.c)."""

import math
import sys

RSA_WEAK_SMALL_N = 1 << 0
RSA_WEAK_SMALL_D = 1 << 1
RSA_WEAK_CLOSE_PQ = 1 << 2
RSA_WEAK_SMOOTH_PM1 = 1 << 3
RSA_WEAK_SMALL_E = 1 << 4


def _is_pm1_smooth(prime_val: int, bound: int = 1_000_000) -> bool:
    if prime_val <= 2:
        return False
    cur = prime_val - 1
    sieve = bytearray(bound + 1)
    for i in range(2, math.isqrt(bound) + 1):
        if not sieve[i]:
            sieve[i * i : bound + 1 : i] = b"\x01" * len(range(i * i, bound + 1, i))
    for p in range(2, bound + 1):
        if not sieve[p]:
            if cur == 1:
                break
            while cur % p == 0:
                cur //= p
    return cur == 1


def rsa_key_check(n: int, e: int, d: int, p: int, q: int, bits: int = 0):
    """Return (flags_bitmask, report_text) matching src/rsa/keycheck.c."""
    flags = 0
    lines = []
    mod_bits = bits if bits else n.bit_length()

    if mod_bits < 2048:
        flags |= RSA_WEAK_SMALL_N
        lines.append("WEAK_SMALL_N: modulus size is under 2048 bits")

    if n > 0 and d > 0 and d <= math.isqrt(n):
        flags |= RSA_WEAK_SMALL_D
        lines.append("WEAK_SMALL_D: private exponent d <= sqrt(N) (vulnerable to Wiener's attack)")

    if p > 0 and q > 0 and mod_bits >= 200:
        if abs(p - q) <= (1 << ((mod_bits // 2) - 100)):
            flags |= RSA_WEAK_CLOSE_PQ
            lines.append("WEAK_CLOSE_PQ: |p - q| <= 2^(bits/2 - 100) (vulnerable to Fermat factorization)")

    if (p > 0 and _is_pm1_smooth(p)) or (q > 0 and _is_pm1_smooth(q)):
        flags |= RSA_WEAK_SMOOTH_PM1
        lines.append("WEAK_SMOOTH_PM1: p-1 or q-1 is 10^6-smooth (vulnerable to Pollard p-1)")

    if 0 < e < 65537:
        flags |= RSA_WEAK_SMALL_E
        lines.append("WEAK_SMALL_E: public exponent e < 65537 (vulnerable to broadcast/small-e attacks)")

    if flags == 0:
        lines.append("no weaknesses found")

    return flags, "\n".join(lines) + "\n"


def selftest() -> int:
    p = 30031
    q = 30047
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 17
    e = pow(d, -1, phi)
    flags, _ = rsa_key_check(n, e, d, p, q, bits=30)
    assert flags & RSA_WEAK_SMALL_N
    assert flags & RSA_WEAK_SMALL_D
    assert flags & RSA_WEAK_SMOOTH_PM1

    p2 = 2 * 1000003 * ((1 << 1002) + 1) + 1
    q2 = 2 * 1000033 * ((1 << 1002) + 3) + 1
    n2 = p2 * q2
    flags2, rep2 = rsa_key_check(n2, 65537, n2 - 1, p2, q2, bits=2048)
    assert flags2 == 0 and rep2.strip() == "no weaknesses found", f"flags2={flags2:#x} rep2={rep2!r}"

    print("keycheck.py selftest passed")
    return 0


def demo() -> int:
    p = 30031
    q = 30047
    n = p * q
    flags, report = rsa_key_check(n, 3, 5, p, q, bits=512)
    print(f"[Weak key] flags={flags:#x}\n{report}", end="")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if "--demo" in sys.argv:
        sys.exit(demo())
    print("Usage: python3 ref/keycheck.py --selftest | --demo")
    sys.exit(1)


