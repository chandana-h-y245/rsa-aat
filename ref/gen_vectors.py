#!/usr/bin/env python3
"""Generate big-number test vectors using Python's built-in integers as ground truth.

Output: tests/vectors.txt, one case per line:
    <op> <a_hex> <b_hex> <m_hex> <expected_hex>
The C test runner (tests/test_main.c) parses this file and checks our bignum library.

Also the place to prototype attacks in Python before the C bignum library is ready.
"""
import random, sys

random.seed(int(sys.argv[1]) if len(sys.argv) > 1 else 2026)

def h(x): return format(x, "x")

def rnd(bits): return random.getrandbits(bits) | 1

lines = []
edge = [0, 1, 2, 0xFFFFFFFF, 0x100000000, (1 << 64) - 1, 1 << 64]
for bits in (32, 64, 128, 512, 1024, 2048):
    for _ in range(20):
        a, b, m = rnd(bits), rnd(bits // 2 or 1), rnd(bits) | (1 << (bits - 1))
        lines += [
            f"add {h(a)} {h(b)} 0 {h(a + b)}",
            f"sub {h(a)} {h(b)} 0 {h(a - b)}",
            f"mul {h(a)} {h(b)} 0 {h(a * b)}",
            f"div {h(a)} {h(b)} 0 {h(a // b)}",
            f"mod {h(a)} {h(b)} 0 {h(a % b)}",
            f"modexp {h(a % m)} {h(b)} {h(m)} {h(pow(a % m, b, m))}",
            f"isqrt {h(a)} 0 0 {h(__import__('math').isqrt(a))}",
        ]
for a in edge:
    for b in edge:
        lines.append(f"add {h(a)} {h(b)} 0 {h(a + b)}")
        lines.append(f"mul {h(a)} {h(b)} 0 {h(a * b)}")
        if b:
            lines.append(f"div {h(a)} {h(b)} 0 {h(a // b)}")

with open("tests/vectors.txt", "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"wrote {len(lines)} vectors to tests/vectors.txt")
