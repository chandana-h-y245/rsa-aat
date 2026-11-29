# Team communication

Notes that everyone needs to know: status, how to use each other's modules, decisions and
open questions. Add to it when you merge something others depend on. Newest status first.

---

## Status — 2026-11-29: all code merged, demo ready

| Module | Owner | State |
|---|---|---|
| `src/bignum/*` | Yashas | **Merged** (PR #1) |
| `src/attacks/timing.c` | Yashas | **Merged** (PR #2); test `test_timing` (PR #12) |
| `src/keygen/keygen.c` | Chandana | **Merged** (PR #3) |
| `src/attacks/factoring.c` | Chandana | Fermat, Pollard p − 1 **merged** (PR #4); Pollard's rho (PR #7) + `test_pollard_rho` (PR #15) |
| `src/rsa/rsa.c` | Kushal | **Merged** (PR #8): encrypt, all 5 decrypt modes, padding; `test_padding` (PR #11) |
| `src/attacks/protocol.c` | Kushal | **Merged** (PR #11): Håstad + common modulus, with `test_hastad`, `test_common_modulus` |
| `src/attacks/wiener.c` | Prathvin | **Merged** (PR #9) |
| `src/rsa/keycheck.c` | Prathvin | **Merged** (PR #10); encoding fixes (PR #14) |
| `bench/bench.c` (`make bench`) | Yashas | **Merged** (PR #13): cost of each countermeasure |
| `demo/demo.c` (`make demo`) + `DEMO.md` | Chandana | Live demo of every attack + presenter's guide |
| `tests/test_main.c` | Prathvin | Every attack and module has a test |

`make test` on `main`: **1024 passed, 0 failed, 0 pending** (whole suite ≈ 3–4.5 s).

- PRs #11–#15 were written by Chandana **on behalf of** Kushal (tests), Yashas (timing test,
  benchmarks) and Prathvin (encoding fixes) while they were unavailable, as agreed in the
  team chat; each commit says so. Kushal's attack code is his own commit. Record this in the
  weekly LMS "who did what". **Pull `main` before you continue.**
- `RSA_DEC_LADDER_BLIND` (blinding) is done in `rsa.c` by Kushal.
- **Demo:** `make demo` (or `./build/demo --pause` when presenting). **Read `DEMO.md`** for the
  step-by-step faculty demonstration and who presents which attack.
- **Cross-check (OpenSSL 3.0 instead of CrypTool):** 18 of our keys (512–2048 bits, normal and
  hardened) pass `openssl rsa -check`; our raw ciphertexts are identical to OpenSSL's and
  OpenSSL decrypts them; OpenSSL keys decrypt correctly with our code in all 5 modes (9/9).
- **What is left:** benchmark run on the presentation laptop, report, rehearsal.

Everything you need is on `main`: **branch from `main`** (`git checkout main && git pull &&
git checkout -b <name>/<task>`).

---

## Rules for every task (definition of done)

1. Only edit files you own (CONTRIBUTING). For `tests/test_main.c` see "Adding tests" below.
2. `make clean && make` with **zero warnings**; `make vectors && make test` with **0 failed**.
3. Every function returns exactly what its header comment says (attacks: 1 / 0 / -1, and fill
   `stats` when it is not NULL: `iterations` and `seconds`).
4. Check the result against Python (big integers) before opening a PR, and keep that Python
   version in `ref/` (CONTRIBUTING asks for one per module; it is also used in the report).
5. One small commit per logical step, message like `rsa: CRT decryption`.
6. Update this file: your row in the status table, your action items, and a short
   "how to use" section for anything other people call.
7. Open a PR into `main`.

### Adding tests to `tests/test_main.c`

The file is Prathvin's. Agreed process: **the owner of a module writes its test function in a
PR that touches only that function and its call in `main()`**; Prathvin is told and merges or
comments. Keep each test fast: the whole suite should stay under ~10 s in CI.

---

## Next steps — Kushal (`src/rsa/rsa.c`, `src/attacks/protocol.c`)

### ✅ Done (on `kushal/padding`)

- `rsa_encrypt_raw`: returns -1 if `m >= n`, otherwise `bn_modexp(c, m, e, n)`.
- `rsa_decrypt_raw` — all 5 modes:
  - `RSA_DEC_PLAIN`: `bn_modexp(m, c, d, n)` — deliberately leaky (timing-attack target).
  - `RSA_DEC_CRT`: Garner's formula. `m1 = c^dp mod p`, `m2 = c^dq mod q`. Safe subtraction: `diff = (m1 - (m2 mod p) + p) mod p`, `h = qinv * diff mod p`, `m = m2 + h*q`.
  - `RSA_DEC_CRT_VERIFY`: CRT then re-encrypt; return -1 (and suppress output) if `m^e mod n ≠ c` (Bellcore).
  - `RSA_DEC_LADDER`: `bn_mont_init`, then `bn_modexp_ladder(m, c, d, bn_bits(n), ctx)`.
  - `RSA_DEC_LADDER_BLIND`: draw `r ∈ [2, n)` with `gcd(r, n) = 1`; `c' = c * r^e mod n`; ladder-decrypt; `m = m' * r^-1 mod n`.
- `rsa_pad` / `rsa_unpad`: verified in C and Python. 501 C checks, 0 failures.
- `ref/padding.py`: Python reference + Håstad with/without padding demo.

### How to use `src/rsa/rsa.c` (for teammates)

```c
rsa_priv key;  rsa_pub pub;
rsa_keygen_cfg cfg = { .bits = 512, .e = 65537, .hardened = 1 };
rsa_keygen(&key, &cfg);
rsa_pub_from_priv(&pub, &key);

bn_t m, c, out;
bn_from_u64(&m, 0xC0FFEE);
rsa_encrypt_raw(&c, &m, &pub);                   /* c = m^e mod n */
rsa_decrypt_raw(&out, &c, &key, RSA_DEC_CRT);    /* 0 ok, -1 on error */
/* bn_cmp(&out, &m) == 0 */

/* Padding: mod_bytes = (bn_bits(&key.n) + 7) / 8 */
size_t kb = (key.bits + 7) / 8;
bn_t em;  uint8_t buf[256];  size_t len;
rsa_pad(&em, (uint8_t*)"hello", 5, kb);
rsa_encrypt_raw(&c, &em, &pub);
rsa_decrypt_raw(&em, &c, &key, RSA_DEC_CRT);
rsa_unpad(buf, &len, sizeof buf, &em, kb);
```

### Still pending

- [x] `atk_hastad`, `atk_common_modulus` (PR #11).
- [x] `test_padding`, `test_hastad`, `test_common_modulus` (PR #11, written on Kushal's behalf).
- [x] Python references `ref/hastad.py` and `ref/common_modulus.py` (written on Kushal's
      behalf; identical results to the C code on 42 cases).
- [x] Cross-check against an independent implementation (OpenSSL; see Status). A CrypTool
      check can still be added on a laptop if the faculty ask for CrypTool specifically.
- [ ] Report sections: padding, Håstad, common modulus.

### 3. `rsa_pad` / `rsa_unpad` ✅ (simplified PKCS#1 v1.5 type 2)
- Layout of `mod_bytes` bytes: `00 02 PS 00 msg`, PS = random **nonzero** bytes,
  `len(PS) = mod_bytes - 3 - len >= 8` (else return -1). `mod_bytes = (bn_bits(&n) + 7) / 8`.
- Random bytes: `bn_rand_bits(&t, 8*k, 0, 0)` + `bn_to_bytes(&t, buf, k)`, then redraw any zero
  byte. Build the block in a byte buffer, then `bn_from_bytes(out, buf, mod_bytes)`.
- `rsa_unpad`: `bn_to_bytes(in, buf, mod_bytes)` (fails if `in` is too big), require
  `buf[0] == 0`, `buf[1] == 2`, at least 8 PS bytes, then a `00`. Copy the rest to `msg` if it
  fits `cap` (else -1), set `*len`. Return the same -1 for every kind of bad padding (do not
  reveal which check failed: that is a padding oracle).
- Check: pad then unpad round-trips for lengths 0..`mod_bytes - 11`; two pads of the same
  message differ; corrupted blocks are rejected.

### 4. `atk_hastad(m, c[3], n[3], stats)` (e = 3, same m, three moduli)
- Return -1 if any two moduli are not coprime (`bn_gcd`).
- CRT: `N = n0 n1 n2`; for each i, `Ni = N / ni`, `yi = Ni⁻¹ mod ni` (`bn_modinv`);
  `x = Σ ci * yi * Ni mod N`. **Size:** reduce `ci * yi mod ni` *before* multiplying by `Ni`,
  so the largest intermediate is about 3 moduli long.
- `m = bn_iroot(x, 3)`; return 1 if `m³ == x`, else 0.
- Demo keys: `rsa_keygen` with `{ .bits = 512, .e = 3 }` three times (not hardened; keygen
  makes sure 3 is invertible). Moduli up to ~1450 bits only (4352-bit capacity), so use 512
  or 1024.
- Countermeasure demo: pad the message with `rsa_pad` separately for each recipient; the CRT
  value is then not a perfect cube and the attack returns 0. Hardened keygen rejects e = 3
  outright.

### 5. `atk_common_modulus(m, c1, c2, n, e1, e2, stats)`
- `bn_egcd(&g, &a, &a_neg, &b, &b_neg, e1, e2)`; return 0 if `g != 1`.
- `m = c1^a * c2^b mod n`. A negative coefficient means using the inverse: if `a_neg`,
  replace `c1` by `c1⁻¹ mod n` (`bn_modinv`) and use `|a|`; same for b. (If the inverse does
  not exist, gcd(c, n) is a factor of n.)
- Demo keys: `rsa_keygen(&k1, { .bits = 512, .e = 65537 })`, then
  `rsa_keygen_shared_modulus(&k2, &k1, 65539)`. Do not use e = 3 here (see keygen notes).
- Countermeasure: unique N per user; with different moduli the attack does not apply.

### 6. Tests (PR touching only these functions in `tests/test_main.c`)
- `test_hastad`: weak case recovers m; padded case returns 0.
- `test_common_modulus`: recovers m from two ciphertexts under the shared N.

---

## Next steps — Prathvin (`src/attacks/wiener.c`, `src/rsa/keycheck.c`, `tests/`)

### 1. `atk_wiener(d_out, pub, stats)`
- Continued-fraction expansion of `e / N` with `bn_divmod` (quotient qi, then swap). Keep the
  convergents `ki / di` with `h(i) = qi * h(i-1) + h(i-2)` (numerators k, start 0, 1) and the
  same for denominators d (start 1, 0).
- For each convergent with `k != 0`: if `(e*d - 1) mod k == 0`, set `phi = (e*d - 1) / k`,
  `s = N - phi + 1` (skip if `bn_sub` fails), `disc = s² - 4N` (skip if negative). If `disc`
  is a perfect square (`bn_isqrt` and square it back), d is found: copy it, return 1.
- Keygen computes **d = e⁻¹ mod φ(N)**, so `e*d - k*φ = 1` holds exactly as Wiener assumes.
- `stats->iterations` = convergents tried. Return 0 when the expansion ends without success
  (hardened keys have d > √N).
- Check: `weak_small_d` keys at 512/1024 bits recover `d == key.d`; hardened keys return 0.

### 2. `rsa_key_check(key, report, cap)`
Return the bitmask of everything detected and write one line per problem (or
"no weaknesses found") with `snprintf` into `report`, never past `cap`.

| Flag | Test |
|---|---|
| `RSA_WEAK_SMALL_N` | `key->bits < 2048` |
| `RSA_WEAK_SMALL_D` | `d <= isqrt(N)` (the README rule d > N^(1/2); this also covers Wiener's N^(1/4)/3) |
| `RSA_WEAK_CLOSE_PQ` | `abs(p − q) <= 2^(bits/2 − 100)` |
| `RSA_WEAK_SMOOTH_PM1` | trial-divide p − 1 and q − 1 by the primes ≤ 10⁶; flag if what is left is 1 (fully smooth) |
| `RSA_WEAK_SMALL_E` | `e < 65537` |

- Check: every keygen weak mode sets its flag; a hardened 2048-bit key returns 0; a hardened
  512-bit key returns only `RSA_WEAK_SMALL_N` (keygen does not enforce size on purpose).

### 3. Tests you own
- `test_key_check` as above.
- Hardened-key checks for the attacks (README: every attack breaks the weak key and **fails on
  the hardened one**): add to `test_wiener` (already there), `test_fermat`
  (`atk_fermat(&p, &q, &hard.n, 1000000, &st) == 0`, ≈ 0.1 s) and `test_pollard`
  (`atk_pollard_pm1(&p, &hard.n, 100000, &st) == 0`, ≈ 0.2 s). Use
  `{ .bits = 512, .e = 65537, .hardened = 1 }`.
- Review and merge the test PRs from Kushal and Yashas.

---

## Next steps — Yashas

- [x] `test_timing` (PR #12, written on Yashas's behalf): 64-bit key, 5000 samples; the attack
      recovers d from `RSA_DEC_PLAIN` (up to 3 attempts, CI is noisy) and fails against
      `RSA_DEC_LADDER`. Passes on GitHub CI.
- [x] Blinding: done by Kushal in `rsa.c`.
- [x] Benchmarks: `make bench` (PR #13, written on Yashas's behalf). See "Benchmarks" below.
- [ ] Run `make bench` on the presentation laptop (nothing else running) and put that table
      in the report; timings in the cloud container vary between runs.
- [ ] Report sections: bignum, timing attack, ladder and blinding, benchmark table.

### Benchmarks (`make bench`)

`make bench` (≈ 10 s) or `./build/bench --quick` (≈ 3 s). Prints Markdown tables: key
generation (normal vs hardened) and decryption time per mode at 512 / 1024 / 2048 bits,
relative to plain. Sample in the container: CRT ≈ 0.25–0.3× plain; ladder and blinding
≈ 1.1–1.8× plain (noisy). `bench/` is outside `src/`, so the test build is unaffected.

---

## Next steps — Chandana

1. [x] Python references `ref/miller_rabin.py`, `ref/fermat.py`, `ref/pollard_pm1.py`
   (see "Python references" below).
2. Hardened-key failure checks for Fermat and Pollard: done by Prathvin in `test_main.c`
   (above); the behaviour is already verified (hardened keys return 0).
3. [x] **Direct factoring**: `atk_pollard_rho` (Brent's Pollard rho) + `ref/pollard_rho.py`.
   **This adds one new prototype to the frozen `include/attacks.h`** (nothing existing
   changed). Please confirm at the next call. Test for `tests/test_main.c` (Prathvin): a
   64-bit `rsa_keygen` key is factored (≈ 0.01 s); a 512-bit key returns 0 with
   `max_iter = 100000` (≈ 0.07 s).
4. [x] `test_pollard_rho` (PR #15).
5. [x] **Demo program**: `make demo` / `./build/demo --pause`, and the presenter's guide
   `DEMO.md`.
6. [ ] Report sections: key generation, Fermat, Pollard p − 1, direct factoring.

### Python references (`ref/`) — how to use them

Standard library only, Python 3. Each file mirrors its C function step for step, with the
same return codes and the same iteration counts, so a C result can be compared directly.

| File | Mirrors | Run |
|---|---|---|
| `ref/miller_rabin.py` | `rsa_is_probable_prime` | `python3 ref/miller_rabin.py 561 0x7fffffff` |
| `ref/fermat.py` | `atk_fermat` | `python3 ref/fermat.py 0x<n> [max_iter]`, `--demo` |
| `ref/pollard_pm1.py` | `atk_pollard_pm1` | `python3 ref/pollard_pm1.py 0x<n> [bound]`, `--demo` |
| `ref/pollard_rho.py` | `atk_pollard_rho` | `python3 ref/pollard_rho.py 0x<n> [max_iter]`, `--demo` |
| `ref/hastad.py` | `atk_hastad` | `python3 ref/hastad.py --demo` |
| `ref/common_modulus.py` | `atk_common_modulus` | `python3 ref/common_modulus.py --demo` |

- Every file has `--selftest`. `--demo` shows a weak key being factored and an ordinary key
  surviving; it is a quick way to explain the attack in the report or to the faculty.
- Checked against the C code: Miller–Rabin agrees on 4,235 numbers; Fermat on 450 cases and
  Pollard p − 1 on 55 cases agree exactly, including factors and iteration counts.
- Write yours the same way (`ref/wiener.py`, `ref/hastad.py`, ...): same steps and return
  values as your C function, a `--selftest`, and a `--demo` if it helps the presentation.

---

## Open questions for the next call

- **Owners:** CrypTool / JCrypTool cross-check (proposed: Kushal), demo program (proposed:
  Chandana), report (everyone writes their own sections). Confirm or change.
- **Header:** confirm the one-line `atk_pollard_rho` addition to `include/attacks.h`.
- **README:** reword the direct-factoring row from "256–512 bits" to "small keys (up to
  ~100 bits here)"?
- **Reviews:** PRs #1–#4 were merged without a GitHub review. CONTRIBUTING says one teammate
  reviews each PR. Decide whether to keep that rule (and record reviews from now on) or update
  CONTRIBUTING.

---

## Using the bignum library (`include/bignum.h`) — Yashas

- Capacity is 136 × 32-bit limbs = **4352 bits**. `bn_mul` is exact only if the two inputs
  together fit (≤ 136 limbs); larger results are silently truncated, as are `bn_add`,
  `bn_shl` and `bn_from_bytes`.
- Every function allows the output to alias an input (`bn_mul(&a, &a, &a)` is fine).
- `bn_sub` returns -1 and leaves `r` untouched if `a < b`. Check it.
- `bn_divmod(q, r, a, b)`: q or r may be NULL; returns -1 if `b == 0`.
- `bn_egcd` returns the signs separately: `g = a*x + b*y` with `x_neg` / `y_neg` = 1 meaning
  negative. Apply them when combining (common-modulus attack).
- `bn_modinv` returns -1 if no inverse exists; result is in `[0, m)`.
- `bn_iroot(r, a, k)` is an exact floor root. For **Håstad with e = 3** the CRT value is about
  3× the modulus size and must fit in 4352 bits, so demo it with **moduli up to ~1450 bits**
  (512 or 1024 is fine, 2048 is not).
- `bn_modexp` is **deliberately leaky** (square-and-multiply over Montgomery multiplication
  with a branching extra reduction). Use it for RSA_DEC_PLAIN only. It supports odd moduli up
  to 135 limbs and even moduli up to 2176 bits.
- Constant-time decryption: `bn_mont_init(&ctx, &n)` once (n must be odd), then
  `bn_modexp_ladder(&m, &c, &d, bn_bits(&n), &ctx)`. **Pass the modulus bit length** as
  `exp_bits` so the loop count does not depend on d, and pass a base that is the ciphertext;
  bits of the exponent above `exp_bits` are ignored.
- `bn_rand_bits(a, bits, set_top, set_odd)` and `bn_rand_range(a, lo, hi)` (`lo <= a < hi`)
  read `/dev/urandom`.

## Timing attack (`atk_timing`) — Yashas

- `key_bits` must be the **exact bit length of d**.
- Practical only at reduced sizes: measured 64-bit modulus, 5000 samples: 8/8 keys recovered
  in ~0.3 s; 96-bit, 10 000 samples ~1 s; 128-bit, 60 000 samples ~10 s. Against the ladder
  it fails (about half the bits wrong, returns 0).
- The oracle should time one decryption and return elapsed nanoseconds; the attack queries
  each ciphertext 5 times and keeps the minimum.

## Key generation (`include/rsa.h`, keygen part) — Chandana

- `rsa_keygen` returns 0 on success, -1 on bad configuration.
- Key size: **32–4096 bits** accepted (intended range 256–2048); `n` always has exactly
  `cfg.bits` bits. Small sizes are allowed on purpose (timing-attack test).
- `cfg.e`: odd, ≥ 3. `0` means 65537, except with `weak_small_d`, where 0 is required and e
  is derived from the small d (`weak_small_d` with a non-zero e is rejected).
- **d = e⁻¹ mod φ(N)** (not λ). Wiener's attack can assume `e·d − k·φ(N) = 1`.
- Stored with **p > q**; `qinv = q⁻¹ mod p`, `dp = d mod (p−1)`, `dq = d mod (q−1)`.
- Weak modes (can be combined):

  | Flag | Construction | Breaks with |
  |---|---|---|
  | `weak_small_d` | d < N^(1/4)/3 | Wiener |
  | `weak_close_pq` | q = next prime after p (\|p − q\| ≈ ln p) | Fermat in < 10 steps |
  | `weak_smooth_pm1` | p − 1 = 2 × distinct primes ≤ `smooth_bound` (0 → 100 000, max 2²⁴) | Pollard p − 1 with bound B = `smooth_bound` |

- `hardened = 1`: ignores all weak flags, **rejects e < 65537** (returns -1), builds each prime
  as p = 2kr + 1 with a large prime r (p − 1 not smooth), and keeps the key only if
  |p − q| > 2^(bits/2 − 100) and d > √N. It does **not** enforce key size (the round-trip
  test uses a 512-bit hardened key); flagging small N is `rsa_key_check`'s job.
- Speed: 512-bit ≈ 7 ms, 2048-bit ≈ 0.4–0.8 s, smooth-p − 1 keys ≈ 0.1 s.
- `rsa_keygen_shared_modulus(&k2, &k1, e2)`: same N, new e. Fails (-1) if e2 is not coprime to
  φ(N). **Common-modulus demo:** use e.g. e1 = 65537, e2 = 65539. e = 3 usually fails
  because 3 divides p − 1 or q − 1 of a key generated for 65537.
- `rsa_is_probable_prime(n, rounds)`: 1 = probably prime, 0 = composite, -1 = randomness
  failure; `rounds <= 0` means 40. It uses the leaky `bn_modexp`, so prime generation is not
  timing-safe (acceptable for this project, noted in the code).

## Factoring attacks (`atk_fermat`, `atk_pollard_pm1`, `atk_pollard_rho`) — Chandana

- Both return 1 = factored, 0 = not found, -1 = bad input, and fill `stats`
  (`iterations`, `seconds`) when it is not NULL.
- `atk_fermat(&p, &q, &n, max_iter, &st)`: on success `p >= q`, `p * q == n`.
  `iterations` = values of a tried. A `weak_close_pq` key factors in 1 step (even at 2048
  bits); a hardened 512-bit key survives 10⁶ steps in ≈ 0.1 s. Returns 0 for a prime N.
- `atk_pollard_pm1(&p, &n, B, &st)`: stage 1 only, B ≤ 2²⁴. On success `p` is *a*
  nontrivial factor (could be either prime). `iterations` = modular exponentiations by a
  prime power. Use the same B as the key's `smooth_bound`: a 512-bit `weak_smooth_pm1` key
  with B = 10⁵ factors in ≈ 0.12 s; a hardened key returns 0 after ≈ 0.19 s.
  It only finds p if p − 1 is B-**power**smooth (every prime power in p − 1 is ≤ B), which
  is what keygen's weak mode produces.
- `atk_pollard_rho(&p, &n, max_iter, &st)`: **direct factoring** of an ordinary key (no
  special weakness needed). Brent's variant of Pollard's rho; cost ≈ √p steps for the
  smaller prime p, so it depends on key size only. `iterations` = polynomial steps; returns
  0 for a prime N or when `max_iter` runs out. Measured on `rsa_keygen` keys:

  | Key size | Time (C) |
  |---|---|
  | 64-bit | ≈ 0.02 s |
  | 80-bit | ≈ 0.2 s |
  | 96-bit | ≈ 3 s |
  | 112-bit | ≈ 63 s |

  Every +16 bits ≈ 16× more work, so 128 bits ≈ 15–20 min and real sizes are out of reach.
  **Demo:** factor 64-, 80- and 96-bit keys live and show the growth; a 2048-bit key with
  `max_iter = 10⁵` returns 0 after ≈ 1 s (10⁶ steps take ≈ 10 s at 2048 bits). Note: the README row says "256–512 bits"; Pollard's rho cannot
  factor those (512-bit RSA needs the number field sieve and large computing resources).
  Suggest rewording that row to "small keys (≤ 100 bits here; 512-bit keys fall to the
  number field sieve)" — README change needs team agreement.
- All three handle even N (returns the factor 2).

## Wiener's attack (`atk_wiener`) — Prathvin

- `atk_wiener(&d_out, &pub, &stats)`: returns 1 when d is recovered (d < N^(1/4)/3), `0` when the continued-fraction expansion of e/N finishes without finding d (e.g., hardened keys), and -1 on invalid input (NULL pointers or zero `n` / `e`).
- Fills `stats->iterations` (convergents tested) and `stats->seconds` when `stats != NULL`.
- Python reference: `python3 ref/wiener.py <n> <e>` (also supports `--selftest` and `--demo`).

## Weak-key checker (`rsa_key_check`) — Prathvin

- `rsa_key_check(&key, report, cap)`: returns a bitmask of detected vulnerabilities (`RSA_WEAK_SMALL_N`, `RSA_WEAK_SMALL_D`, `RSA_WEAK_CLOSE_PQ`, `RSA_WEAK_SMOOTH_PM1`, `RSA_WEAK_SMALL_E`) and writes a human-readable line per weakness (or "no weaknesses found") into `report` without exceeding `cap`.
- Python reference: `python3 ref/keycheck.py --selftest` (also supports `--demo`).

---

## Decisions log

- 2026-11-29: `bn_modexp` reimplemented over Montgomery multiplication with a branching extra
  reduction, so the timing attack can recover d bit by bit (the earlier version leaked only
  the Hamming weight). The ladder is unchanged. (Yashas)
- 2026-11-29: Hardened keygen does not enforce a minimum key size; small N is reported by the
  key checker instead. (Chandana)
- 2026-11-29: Proposed process for `tests/test_main.c`: module owners add their own test
  function by PR; Prathvin merges. To be confirmed at the next call.
- 2026-11-29: `atk_pollard_rho` added to `include/attacks.h` for the README's "direct
  factoring" row, which had no function. New prototype only; no existing signature changed.
  Needs the team's confirmation (frozen-interface rule). (Chandana)
- 2026-11-29: `COMMUNICATION.md` on `main` had been saved from Windows with the wrong encoding
  (garbled "—", "−", "Σ", "φ") and PowerShell had eaten the backticks in the Wiener / key-checker
  sections. Repaired while merging PR #8. **Windows users: edit this file in VS Code / an editor,
  not with PowerShell `Set-Content` / `echo`, and save as UTF-8.** (Chandana)
- 2026-11-29: Second executables live outside `src/`: `bench/` with `make bench` (PR #13);
  the demo will follow the same pattern (`demo/`, `make demo`). Merged by Chandana. (Chandana)
- 2026-11-29: README direct-factoring row changed from "256–512 bits" to "small keys
  (≈ 64–100 bits here)" (Pollard's rho cannot factor 256–512-bit keys); README also lists
  `make demo` / `make bench` and the OpenSSL cross-check. (Chandana)
