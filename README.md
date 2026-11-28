# RSA from First Principles in C

**Effect of parameter choice on RSA security — attack demonstrations and countermeasures**

RSA is mathematically secure. When it breaks in practice, the cause is almost always a bad parameter
choice or careless implementation, not the maths. This project builds RSA from scratch in C — with no
cryptographic or big-number libraries — makes every security parameter configurable, deliberately
chooses weak settings, breaks them with known cryptanalytic attacks, and then shows how the correct
settings and implementation countermeasures defeat each attack.

> Cryptography AAT · Department of Computer Science & Engineering · B.M.S. College of Engineering

---

## Why this matters

A weak RSA key still encrypts and decrypts correctly, so ordinary functional testing cannot detect it.
The weakness only appears when you look at the arithmetic relationship between the key values, or at
how long decryption takes. Hand-written RSA — common in embedded and IoT firmware where full crypto
libraries do not fit — is exactly where these mistakes happen.

## What the project demonstrates

| Parameter varied | Weak setting | Attack | Countermeasure |
|---|---|---|---|
| Private exponent d | d < N^(1/4) / 3 | **Wiener** — continued fractions of e/N recover d | Enforce d > N^(1/2) |
| Gap between p and q | \|p − q\| small | **Fermat factorization** — search from ⌈√N⌉ | Enforce \|p − q\| > 2^(n/2 − 100) |
| Structure of p − 1 | p − 1 is B-smooth | **Pollard p − 1** | Strong / safe primes |
| Public exponent e | e = 3, no padding, same message to 3 users | **Håstad broadcast** — CRT + integer cube root | e = 65537 + randomized padding |
| Modulus reuse | Same N, different e | **Common-modulus attack** — Bézout coefficients | Unique N per user |
| Exponentiation method | Square-and-multiply | **Timing side channel** — recover d bit by bit | Constant-time Montgomery ladder + blinding |
| Key size | 256 – 512 bits | **Direct factoring** | ≥ 2048 bits |

For every row the demo follows the same loop: **generate weak key → encrypt → break it → generate
hardened key → show the attack fails**, along with the performance cost of each fix.

## Architecture

```
include/
  bignum.h     arbitrary-precision integers: add, sub, mul, div/mod, gcd, modinv,
               integer roots, Montgomery arithmetic, constant-time ladder
  rsa.h        key generation (Miller–Rabin, CRT params, weak/hardened modes),
               encryption, decryption (plain / CRT / CRT-verify / ladder / blinded),
               padding, weak-key checker
  attacks.h    Wiener, Fermat, Pollard p−1, Håstad, common modulus, timing
src/
  bignum/      big-number library and Montgomery arithmetic
  keygen/      prime generation and RSA key generation
  rsa/         encryption, decryption, padding, weak-key checker
  attacks/     one file per attack family
tests/         test runner and generated reference vectors
ref/           Python reference implementations and vector generator
```

Every layer depends only on the one beneath it: `attacks → rsa → bignum`. Nothing links against
GMP, OpenSSL or any other library — randomness comes directly from `/dev/urandom`.

## Build and run

Requires a C11 compiler, `make` and Python 3 (Linux, macOS, or WSL on Windows).

```bash
make            # build
make vectors    # generate big-number reference vectors from Python's integers
make test       # run the test suite (PASS / FAIL / PENDING per test)
```

## Validation

- **Big-number correctness** — about 1,000 operations checked against Python's arbitrary-precision
  integers, including limb-boundary edge cases.
- **RSA correctness** — round-trip tests on edge inputs (m = 0, 1, N − 1) across all five decryption modes,
  and rejection of m ≥ N.
- **Attacks** — each attack must succeed on its weak key and fail on a hardened key.
- **Cross-check** — keys and ciphertexts compared against CrypTool / JCrypTool.
- **Benchmarks** — key generation and decryption time across key sizes and decryption methods.

## Status

Interfaces are fixed; modules are being implemented. Run `make test` for current progress.

## Team

Yashas G S · Chandana H Y · Kushal Kn · Prathvin

## References

- M. Wiener, *Cryptanalysis of Short RSA Secret Exponents*, IEEE Trans. Inf. Theory, 1990
- P. Kocher, *Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS, and Other Systems*, CRYPTO 1996
- D. Boneh, *Twenty Years of Attacks on the RSA Cryptosystem*, Notices of the AMS, 1999
- J. Håstad, *Solving Simultaneous Modular Equations of Low Degree*, SIAM J. Computing, 1988
- J. Pollard, *Theorems on Factorization and Primality Testing*, Proc. Cambridge Phil. Soc., 1974
- P. Montgomery, *Modular Multiplication Without Trial Division*, Math. of Computation, 1985
