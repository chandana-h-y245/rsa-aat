#!/usr/bin/env python3
"""Reference implementation of Wiener's small-d RSA attack (mirrors src/attacks/wiener.c)."""

import math
import sys
import time


def atk_wiener(n: int, e: int):
    """Recover private exponent d from (n, e) when d < N^(1/4)/3.

    Returns (status, d_or_none, iterations, seconds):
      status = 1 if recovered, 0 if not found, -1 on invalid input.
    """
    t0 = time.perf_counter()
    if n <= 0 or e <= 0:
        return -1, None, 0, 0.0

    num, den = e, n
    k_prev2, k_prev1 = 0, 1
    d_prev2, d_prev1 = 1, 0
    iterations = 0

    while den != 0:
        q, r = divmod(num, den)
        k_curr = q * k_prev1 + k_prev2
        d_curr = q * d_prev1 + d_prev2
        iterations += 1

        if k_curr != 0:
            ed_minus_1 = e * d_curr - 1
            if ed_minus_1 > 0 and ed_minus_1 % k_curr == 0:
                phi = ed_minus_1 // k_curr
                s = n - phi + 1
                if s >= 0:
                    disc = s * s - 4 * n
                    if disc >= 0:
                        root = math.isqrt(disc)
                        if root * root == disc:
                            return 1, d_curr, iterations, time.perf_counter() - t0

        num, den = den, r
        k_prev2, k_prev1 = k_prev1, k_curr
        d_prev2, d_prev1 = d_prev1, d_curr

    return 0, None, iterations, time.perf_counter() - t0


def selftest() -> int:
    # Classic small-d example: p = 379, q = 239 -> N = 90581, phi = 89964, d = 5, e = 17993
    status, d, iters, _ = atk_wiener(90581, 17993)
    assert status == 1 and d == 5, f"Expected d=5, got status={status}, d={d}"

    # Larger synthetic weak key (512-bit N, small d)
    p = 0xD4B9F3A1B7C5E9D3B1A7F5E3D1C9B7A5F3E1D9C7B5A3F1E9D7C5B3A1F9E7D5C3
    q = 0xC3A1F9E7D5C3B1A9F7E5D3C1B9A7F5E3D1C9B7A5F3E1D9C7B5A3F1E9D7C5B3A7
    n = p * q
    phi = (p - 1) * (q - 1)
    d_true = 104729  # well below N^(1/4)/3
    e = pow(d_true, -1, phi)
    status, d_rec, iters, _ = atk_wiener(n, e)
    assert status == 1 and d_rec == d_true, "Failed on 512-bit small-d key"

    # Hardened-style large d (e = 65537 -> d ~ phi) must fail cleanly (status == 0)
    e_hard = 65537
    status_h, d_hard, _, _ = atk_wiener(n, e_hard)
    assert status_h == 0 and d_hard is None, "Should fail on large d"

    print(f"wiener.py selftest passed (convergents={iters})")
    return 0


def demo() -> int:
    p = 0xD4B9F3A1B7C5E9D3B1A7F5E3D1C9B7A5F3E1D9C7B5A3F1E9D7C5B3A1F9E7D5C3
    q = 0xC3A1F9E7D5C3B1A9F7E5D3C1B9A7F5E3D1C9B7A5F3E1D9C7B5A3F1E9D7C5B3A7
    n = p * q
    phi = (p - 1) * (q - 1)

    d_weak = 104729
    e_weak = pow(d_weak, -1, phi)
    st, d_found, iters, sec = atk_wiener(n, e_weak)
    print(f"[Weak key]     status={st}, recovered_match={d_found == d_weak}, convergents={iters}, time={sec*1e3:.3f} ms")

    st_h, _, iters_h, sec_h = atk_wiener(n, 65537)
    print(f"[Hardened key] status={st_h} (attack defeated), convergents={iters_h}, time={sec_h*1e3:.3f} ms")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    if "--demo" in sys.argv:
        sys.exit(demo())
    if len(sys.argv) == 3:
        n_val = int(sys.argv[1], 0)
        e_val = int(sys.argv[2], 0)
        st, d_val, iters, sec = atk_wiener(n_val, e_val)
        print(f"status={st} d={hex(d_val) if d_val else None} iterations={iters} seconds={sec:.6f}")
        sys.exit(0)
    print("Usage: python3 ref/wiener.py <n> <e> | --selftest | --demo")
    sys.exit(1)
