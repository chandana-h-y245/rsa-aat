# Team communication

Notes that everyone needs to know: status, how to use each other's modules, decisions and
open questions. Add to it when you merge something others depend on. Newest status first.

---

## Status â€” 2026-11-29 (after PR #4)

| Module | Owner | State |
|---|---|---|
| `src/bignum/*` | Yashas | **Merged** (PR #1) |
| `src/attacks/timing.c` | Yashas | **Merged** (PR #2) |
| `src/keygen/keygen.c` | Chandana | **Merged** (PR #3) |
| `src/attacks/factoring.c` | Chandana | Fermat, Pollard p âˆ’ 1 **merged** (PR #4); Pollard's rho on `chandana/direct-factoring` |
| `src/rsa/rsa.c` | Kushal | Not started: **now the main blocker** |
| `src/attacks/protocol.c` | Kushal | Not started |
| `src/attacks/wiener.c` | Prathvin | **Implemented** (`prathvin/wiener`) |
| `src/rsa/keycheck.c` | Prathvin | **Implemented** (`prathvin/keycheck`) |
| `tests/test_main.c` | Prathvin | **Updated** (`test_key_check` + hardened checks added) |

`make test` on `main`: **983 passed, 0 failed, 21 pending**.

- The 20 round-trip tests are pending on `rsa_encrypt_raw` / `rsa_decrypt_raw` (Kushal).
- The Wiener test is pending on `atk_wiener` (Prathvin).
- Fermat and Pollard p âˆ’ 1 tests pass.
- "encrypt rejects m >= n" passes only because the `rsa_encrypt_raw` stub returns -1 for
  everything. It becomes a real check once encryption is implemented.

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

## Next steps â€” Kushal (`src/rsa/rsa.c`, `src/attacks/protocol.c`)

Highest priority: decryption unblocks 20 tests and every benchmark.

### 1. `rsa_encrypt_raw(c, m, pub)`
- Return -1 if `m >= n` (`bn_cmp(m, &pub->n) >= 0`).
- `bn_modexp(c, m, &pub->e, &pub->n)`; return 0. (The exponent is public, so the leaky
  `bn_modexp` is fine here.)

### 2. `rsa_decrypt_raw(m, c, key, mode)`
Return -1 if `c >= n` or the mode is unknown. Then:

| Mode | How |
|---|---|
| `RSA_DEC_PLAIN` | `bn_modexp(m, c, &key->d, &key->n)`. This is the leaky one that the timing attack targets. |
| `RSA_DEC_CRT` | `m1 = c^dp mod p`, `m2 = c^dq mod q` (`bn_modexp`). Garner: `h = qinv * (m1 - m2) mod p`, then `m = m2 + h * q`. Keygen stores **p > q** and `qinv = qâ»Â¹ mod p`. `bn_sub` fails if `m1 < m2`, so compute `(m1 + p - (m2 mod p)) mod p` instead. |
| `RSA_DEC_CRT_VERIFY` | Do the CRT decryption, then check `m^e mod n == c`. If not, return **-1** and do not output m (Bellcore fault-attack defence: a faulty CRT result leaks a factor). |
| `RSA_DEC_LADDER` | `bn_mont_init(&ctx, &key->n)`, then `bn_modexp_ladder(m, c, &key->d, bn_bits(&key->n), &ctx)`. Always pass the **modulus** bit length, not `bn_bits(d)`. |
| `RSA_DEC_LADDER_BLIND` | Pick random `r` in `[2, n)` with `gcd(r, n) = 1` (`bn_rand_range`, `bn_gcd`). `c' = c * r^e mod n`, `m' = ladder(c')`, `m = m' * râ»Â¹ mod n` (`bn_modinv`). Coordinate with Yashas, who owns the blinding countermeasure. |

- Products: `bn_mul` then `bn_mod`. Two n-sized numbers fit for n â‰¤ 2176 bits.
- Check: the 20 round-trip tests (m = 0, 1, n âˆ’ 1, 0xC0FFEE Ã— 5 modes) must pass, and all five
  modes must give the same m for random c at 512, 1024 and 2048 bits.

### 3. `rsa_pad` / `rsa_unpad` (simplified PKCS#1 v1.5 type 2)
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
- CRT: `N = n0 n1 n2`; for each i, `Ni = N / ni`, `yi = Niâ»Â¹ mod ni` (`bn_modinv`);
  `x = Î£ ci * yi * Ni mod N`. **Size:** reduce `ci * yi mod ni` *before* multiplying by `Ni`,
  so the largest intermediate is about 3 moduli long.
- `m = bn_iroot(x, 3)`; return 1 if `mÂ³ == x`, else 0.
- Demo keys: `rsa_keygen` with `{ .bits = 512, .e = 3 }` three times (not hardened; keygen
  makes sure 3 is invertible). Moduli up to ~1450 bits only (4352-bit capacity), so use 512
  or 1024.
- Countermeasure demo: pad the message with `rsa_pad` separately for each recipient; the CRT
  value is then not a perfect cube and the attack returns 0. Hardened keygen rejects e = 3
  outright.

### 5. `atk_common_modulus(m, c1, c2, n, e1, e2, stats)`
- `bn_egcd(&g, &a, &a_neg, &b, &b_neg, e1, e2)`; return 0 if `g != 1`.
- `m = c1^a * c2^b mod n`. A negative coefficient means using the inverse: if `a_neg`,
  replace `c1` by `c1â»Â¹ mod n` (`bn_modinv`) and use `|a|`; same for b. (If the inverse does
  not exist, gcd(c, n) is a factor of n.)
- Demo keys: `rsa_keygen(&k1, { .bits = 512, .e = 65537 })`, then
  `rsa_keygen_shared_modulus(&k2, &k1, 65539)`. Do not use e = 3 here (see keygen notes).
- Countermeasure: unique N per user; with different moduli the attack does not apply.

### 6. Tests (PR touching only these functions in `tests/test_main.c`)
- `test_hastad`: weak case recovers m; padded case returns 0.
- `test_common_modulus`: recovers m from two ciphertexts under the shared N.

---

## Next steps â€” Prathvin (`src/attacks/wiener.c`, `src/rsa/keycheck.c`, `tests/`)

### 1. `atk_wiener(d_out, pub, stats)`
- Continued-fraction expansion of `e / N` with `bn_divmod` (quotient qi, then swap). Keep the
  convergents `ki / di` with `h(i) = qi * h(i-1) + h(i-2)` (numerators k, start 0, 1) and the
  same for denominators d (start 1, 0).
- For each convergent with `k != 0`: if `(e*d - 1) mod k == 0`, set `phi = (e*d - 1) / k`,
  `s = N - phi + 1` (skip if `bn_sub` fails), `disc = sÂ² - 4N` (skip if negative). If `disc`
  is a perfect square (`bn_isqrt` and square it back), d is found: copy it, return 1.
- Keygen computes **d = eâ»Â¹ mod Ï†(N)**, so `e*d - k*Ï† = 1` holds exactly as Wiener assumes.
- `stats->iterations` = convergents tried. Return 0 when the expansion ends without success
  (hardened keys have d > âˆšN).
- Check: `weak_small_d` keys at 512/1024 bits recover `d == key.d`; hardened keys return 0.

### 2. `rsa_key_check(key, report, cap)`
Return the bitmask of everything detected and write one line per problem (or
"no weaknesses found") with `snprintf` into `report`, never past `cap`.

| Flag | Test |
|---|---|
| `RSA_WEAK_SMALL_N` | `key->bits < 2048` |
| `RSA_WEAK_SMALL_D` | `d <= isqrt(N)` (the README rule d > N^(1/2); this also covers Wiener's N^(1/4)/3) |
| `RSA_WEAK_CLOSE_PQ` | `abs(p âˆ’ q) <= 2^(bits/2 âˆ’ 100)` |
| `RSA_WEAK_SMOOTH_PM1` | trial-divide p âˆ’ 1 and q âˆ’ 1 by the primes â‰¤ 10â¶; flag if what is left is 1 (fully smooth) |
| `RSA_WEAK_SMALL_E` | `e < 65537` |

- Check: every keygen weak mode sets its flag; a hardened 2048-bit key returns 0; a hardened
  512-bit key returns only `RSA_WEAK_SMALL_N` (keygen does not enforce size on purpose).

### 3. Tests you own
- `test_key_check` as above.
- Hardened-key checks for the attacks (README: every attack breaks the weak key and **fails on
  the hardened one**): add to `test_wiener` (already there), `test_fermat`
  (`atk_fermat(&p, &q, &hard.n, 1000000, &st) == 0`, â‰ˆ 0.1 s) and `test_pollard`
  (`atk_pollard_pm1(&p, &hard.n, 100000, &st) == 0`, â‰ˆ 0.2 s). Use
  `{ .bits = 512, .e = 65537, .hardened = 1 }`.
- Review and merge the test PRs from Kushal and Yashas.

---

## Next steps â€” Yashas (`tests` for timing, blinding)

### 1. `test_timing` (PR touching only this function in `tests/test_main.c`)
- Key: `rsa_keygen(&k, { .bits = 64, .e = 65537 })`. Oracle context = the key; oracle =
  time one `bn_modexp(&m, c, &k.d, &k.n)` with `timespec_get` and return nanoseconds.
- `atk_timing(&d, &pub, oracle, &k, 5000, bn_bits(&k.d), &st)` must return 1 with `d == k.d`.
- Second oracle with `bn_modexp_ladder(&m, c, &k.d, bn_bits(&k.n), &ctx)`: must not recover d.
- **CI risk:** GitHub's runners are noisier than our machines. Run it in CI a few times
  before relying on it; if it flakes, allow up to 3 attempts inside the test, or raise the
  samples to 10 000.

### 2. Blinding (`RSA_DEC_LADDER_BLIND`)
- Agree with Kushal who writes it (recipe is in Kushal's table). Either way, add a timing
  comparison of LADDER vs LADDER_BLIND to the benchmarks.

### 3. Benchmarks (proposed owner: Yashas)
- Small program or test mode that prints, for 512 / 1024 / 2048 bits: keygen time (normal,
  hardened), and decryption time per mode (PLAIN, CRT, CRT_VERIFY, LADDER, LADDER_BLIND).
  This is the "performance cost of each fix" table in the README. Needs Kushal's `rsa.c`.
  Adding a second `main` needs a Makefile target (see Open questions).

---

## Next steps â€” Chandana

1. [x] Python references `ref/miller_rabin.py`, `ref/fermat.py`, `ref/pollard_pm1.py`
   (see "Python references" below).
2. Hardened-key failure checks for Fermat and Pollard: done by Prathvin in `test_main.c`
   (above); the behaviour is already verified (hardened keys return 0).
3. [x] **Direct factoring**: `atk_pollard_rho` (Brent's Pollard rho) + `ref/pollard_rho.py`.
   **This adds one new prototype to the frozen `include/attacks.h`** (nothing existing
   changed). Please confirm at the next call. Test for `tests/test_main.c` (Prathvin): a
   64-bit `rsa_keygen` key is factored (â‰ˆ 0.01 s); a 512-bit key returns 0 with
   `max_iter = 100000` (â‰ˆ 0.07 s).
4. Proposed: the **demo program** (README: weak key â†’ encrypt â†’ break â†’ hardened key â†’ attack
   fails, for every row of the table), once `rsa.c` and the remaining attacks are in.

### Python references (`ref/`) â€” how to use them

Standard library only, Python 3. Each file mirrors its C function step for step, with the
same return codes and the same iteration counts, so a C result can be compared directly.

| File | Mirrors | Run |
|---|---|---|
| `ref/miller_rabin.py` | `rsa_is_probable_prime` | `python3 ref/miller_rabin.py 561 0x7fffffff` |
| `ref/fermat.py` | `atk_fermat` | `python3 ref/fermat.py 0x<n> [max_iter]`, `--demo` |
| `ref/pollard_pm1.py` | `atk_pollard_pm1` | `python3 ref/pollard_pm1.py 0x<n> [bound]`, `--demo` |
| `ref/pollard_rho.py` | `atk_pollard_rho` | `python3 ref/pollard_rho.py 0x<n> [max_iter]`, `--demo` |

- Every file has `--selftest`. `--demo` shows a weak key being factored and an ordinary key
  surviving; it is a quick way to explain the attack in the report or to the faculty.
- Checked against the C code: Millerâ€“Rabin agrees on 4,235 numbers; Fermat on 450 cases and
  Pollard p âˆ’ 1 on 55 cases agree exactly, including factors and iteration counts.
- Write yours the same way (`ref/wiener.py`, `ref/hastad.py`, ...): same steps and return
  values as your C function, a `--selftest`, and a `--demo` if it helps the presentation.

---

## Open questions for the next call

- **Unassigned work:** CrypTool / JCrypTool cross-check (proposed: Kushal, after `rsa.c`),
  benchmarks (proposed: Yashas), demo program (proposed: Chandana), report (everyone writes
  their own sections). Confirm or change.
- **Second executable:** the Makefile builds every `src/*/*.c` into the test binary, so a demo
  or benchmark `main()` cannot live in `src/`. Proposal: `demo/` and `bench/` folders with
  their own `make demo` / `make bench` targets (Makefile change needs team agreement).
- **Reviews:** PRs #1â€“#4 were merged without a GitHub review. CONTRIBUTING says one teammate
  reviews each PR. Decide whether to keep that rule (and record reviews from now on) or update
  CONTRIBUTING.

---

## Using the bignum library (`include/bignum.h`) â€” Yashas

- Capacity is 136 Ã— 32-bit limbs = **4352 bits**. `bn_mul` is exact only if the two inputs
  together fit (â‰¤ 136 limbs); larger results are silently truncated, as are `bn_add`,
  `bn_shl` and `bn_from_bytes`.
- Every function allows the output to alias an input (`bn_mul(&a, &a, &a)` is fine).
- `bn_sub` returns -1 and leaves `r` untouched if `a < b`. Check it.
- `bn_divmod(q, r, a, b)`: q or r may be NULL; returns -1 if `b == 0`.
- `bn_egcd` returns the signs separately: `g = a*x + b*y` with `x_neg` / `y_neg` = 1 meaning
  negative. Apply them when combining (common-modulus attack).
- `bn_modinv` returns -1 if no inverse exists; result is in `[0, m)`.
- `bn_iroot(r, a, k)` is an exact floor root. For **HÃ¥stad with e = 3** the CRT value is about
  3Ã— the modulus size and must fit in 4352 bits, so demo it with **moduli up to ~1450 bits**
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

## Timing attack (`atk_timing`) â€” Yashas

- `key_bits` must be the **exact bit length of d**.
- Practical only at reduced sizes: measured 64-bit modulus, 5000 samples: 8/8 keys recovered
  in ~0.3 s; 96-bit, 10 000 samples ~1 s; 128-bit, 60 000 samples ~10 s. Against the ladder
  it fails (about half the bits wrong, returns 0).
- The oracle should time one decryption and return elapsed nanoseconds; the attack queries
  each ciphertext 5 times and keeps the minimum.

## Key generation (`include/rsa.h`, keygen part) â€” Chandana

- `rsa_keygen` returns 0 on success, -1 on bad configuration.
- Key size: **32â€“4096 bits** accepted (intended range 256â€“2048); `n` always has exactly
  `cfg.bits` bits. Small sizes are allowed on purpose (timing-attack test).
- `cfg.e`: odd, â‰¥ 3. `0` means 65537, except with `weak_small_d`, where 0 is required and e
  is derived from the small d (`weak_small_d` with a non-zero e is rejected).
- **d = eâ»Â¹ mod Ï†(N)** (not Î»). Wiener's attack can assume `eÂ·d âˆ’ kÂ·Ï†(N) = 1`.
- Stored with **p > q**; `qinv = qâ»Â¹ mod p`, `dp = d mod (pâˆ’1)`, `dq = d mod (qâˆ’1)`.
- Weak modes (can be combined):

  | Flag | Construction | Breaks with |
  |---|---|---|
  | `weak_small_d` | d < N^(1/4)/3 | Wiener |
  | `weak_close_pq` | q = next prime after p (\|p âˆ’ q\| â‰ˆ ln p) | Fermat in < 10 steps |
  | `weak_smooth_pm1` | p âˆ’ 1 = 2 Ã— distinct primes â‰¤ `smooth_bound` (0 â†’ 100 000, max 2Â²â´) | Pollard p âˆ’ 1 with bound B = `smooth_bound` |

- `hardened = 1`: ignores all weak flags, **rejects e < 65537** (returns -1), builds each prime
  as p = 2kr + 1 with a large prime r (p âˆ’ 1 not smooth), and keeps the key only if
  |p âˆ’ q| > 2^(bits/2 âˆ’ 100) and d > âˆšN. It does **not** enforce key size (the round-trip
  test uses a 512-bit hardened key); flagging small N is `rsa_key_check`'s job.
- Speed: 512-bit â‰ˆ 7 ms, 2048-bit â‰ˆ 0.4â€“0.8 s, smooth-p âˆ’ 1 keys â‰ˆ 0.1 s.
- `rsa_keygen_shared_modulus(&k2, &k1, e2)`: same N, new e. Fails (-1) if e2 is not coprime to
  Ï†(N). **Common-modulus demo:** use e.g. e1 = 65537, e2 = 65539. e = 3 usually fails
  because 3 divides p âˆ’ 1 or q âˆ’ 1 of a key generated for 65537.
- `rsa_is_probable_prime(n, rounds)`: 1 = probably prime, 0 = composite, -1 = randomness
  failure; `rounds <= 0` means 40. It uses the leaky `bn_modexp`, so prime generation is not
  timing-safe (acceptable for this project, noted in the code).

## Factoring attacks (`atk_fermat`, `atk_pollard_pm1`, `atk_pollard_rho`) â€” Chandana

- Both return 1 = factored, 0 = not found, -1 = bad input, and fill `stats`
  (`iterations`, `seconds`) when it is not NULL.
- `atk_fermat(&p, &q, &n, max_iter, &st)`: on success `p >= q`, `p * q == n`.
  `iterations` = values of a tried. A `weak_close_pq` key factors in 1 step (even at 2048
  bits); a hardened 512-bit key survives 10â¶ steps in â‰ˆ 0.1 s. Returns 0 for a prime N.
- `atk_pollard_pm1(&p, &n, B, &st)`: stage 1 only, B â‰¤ 2Â²â´. On success `p` is *a*
  nontrivial factor (could be either prime). `iterations` = modular exponentiations by a
  prime power. Use the same B as the key's `smooth_bound`: a 512-bit `weak_smooth_pm1` key
  with B = 10âµ factors in â‰ˆ 0.12 s; a hardened key returns 0 after â‰ˆ 0.19 s.
  It only finds p if p âˆ’ 1 is B-**power**smooth (every prime power in p âˆ’ 1 is â‰¤ B), which
  is what keygen's weak mode produces.
- `atk_pollard_rho(&p, &n, max_iter, &st)`: **direct factoring** of an ordinary key (no
  special weakness needed). Brent's variant of Pollard's rho; cost â‰ˆ âˆšp steps for the
  smaller prime p, so it depends on key size only. `iterations` = polynomial steps; returns
  0 for a prime N or when `max_iter` runs out. Measured on `rsa_keygen` keys:

  | Key size | Time (C) |
  |---|---|
  | 64-bit | â‰ˆ 0.02 s |
  | 80-bit | â‰ˆ 0.2 s |
  | 96-bit | â‰ˆ 3 s |
  | 112-bit | â‰ˆ 63 s |

  Every +16 bits â‰ˆ 16Ã— more work, so 128 bits â‰ˆ 15â€“20 min and real sizes are out of reach.
  **Demo:** factor 64-, 80- and 96-bit keys live and show the growth; a 2048-bit key with
  `max_iter = 10âµ` returns 0 after â‰ˆ 1 s (10â¶ steps take â‰ˆ 10 s at 2048 bits). Note: the README row says "256â€“512 bits"; Pollard's rho cannot
  factor those (512-bit RSA needs the number field sieve and large computing resources).
  Suggest rewording that row to "small keys (â‰¤ 100 bits here; 512-bit keys fall to the
  number field sieve)" â€” README change needs team agreement.
- All three handle even N (returns the factor 2).

---


## Wiener's attack (tk_wiener) — Prathvin

- tk_wiener(&d_out, &pub, &stats): returns 1 when d is recovered (d < N^(1/4)/3),   when the continued-fraction expansion of e/N finishes without finding d (e.g., hardened keys), and -1 on invalid input (NULL pointers or zero 
/e).
- Fills stats->iterations (convergents tested) and stats->seconds when stats != NULL.
- Python reference: python3 ref/wiener.py <n> <e> (also supports --selftest and --demo).

## Weak-key checker (sa_key_check) — Prathvin

- sa_key_check(&key, report, cap): returns a bitmask of detected vulnerabilities (RSA_WEAK_SMALL_N, RSA_WEAK_SMALL_D, RSA_WEAK_CLOSE_PQ, RSA_WEAK_SMOOTH_PM1, RSA_WEAK_SMALL_E) and writes a human-readable line per weakness (or "no weaknesses found") into eport without exceeding cap.
- Python reference: python3 ref/keycheck.py --selftest (also supports --demo).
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


