# Team communication

Notes that everyone needs to know: status, how to use each other's modules, decisions and
open questions. Add to it when you merge something others depend on. Newest status first.

---

## Status — 2026-11-29

| Module | Owner | State |
|---|---|---|
| `src/bignum/*` | Yashas | **Merged** (PR #1) |
| `src/attacks/timing.c` | Yashas | **Merged** (PR #2) |
| `src/keygen/keygen.c` | Chandana | **Merged** (PR #3) |
| `src/attacks/factoring.c` | Chandana | Done on `chandana/factoring`, PR to `main` pending |
| `src/rsa/rsa.c` | Kushal | Not started |
| `src/attacks/protocol.c` | Kushal | Not started |
| `src/attacks/wiener.c` | Prathvin | Not started |
| `src/rsa/keycheck.c` | Prathvin | Not started |
| `tests/test_main.c` | Prathvin | Needs `test_key_check`, `test_hastad`, `test_common_modulus`, `test_timing` |

`make test` on `chandana/factoring`: **983 passed, 0 failed, 21 pending**.

- The 20 round-trip tests are pending on `rsa_decrypt_raw` (Kushal).
- The Wiener test is pending on `atk_wiener` (Prathvin); keygen's `weak_small_d` is ready for it.
- Fermat and Pollard p − 1 tests pass.
- "encrypt rejects m >= n" passes only because the `rsa_encrypt_raw` stub returns -1 for
  everything. It is not a real pass yet.

Bignum and keygen are on `main`: **branch from `main`** for all new work.

---

## Action items

**Chandana**
- [x] Keygen merged (PR #3).
- [x] `atk_fermat`, `atk_pollard_pm1` on `chandana/factoring`.
- [ ] Open PR `chandana/factoring` → `main`; needs a reviewer.
- [ ] With Prathvin: tests that Fermat and Pollard **fail on a hardened key** (README rule:
      every attack breaks the weak key and fails on the hardened one).
- [ ] Python references `ref/fermat.py`, `ref/pollard_pm1.py`.

**Kushal**
- [ ] `rsa_encrypt_raw`, `rsa_decrypt_raw` (all five modes), `rsa_pad`, `rsa_unpad`.
      The 20 round-trip tests unblock as soon as decryption works.
- [ ] `atk_hastad`, `atk_common_modulus`.
- [ ] Agree with Yashas who writes `RSA_DEC_LADDER_BLIND` (blinding is Yashas's
      countermeasure in CONTRIBUTING, but the mode lives in `rsa.c`).

**Prathvin**
- [ ] `atk_wiener`, `rsa_key_check`.
- [ ] Decide how teammates add their tests to `tests/test_main.c` (PR against your file, or
      you write them). Pending: `test_hastad`, `test_common_modulus` (Kushal), `test_timing`
      (Yashas), `test_key_check` (you).

**Yashas**
- [ ] `test_timing`: 64-bit key from `rsa_keygen`, 5000 samples. Attack must recover d
      against `bn_modexp` and fail against the ladder (~1 s total). Needs Prathvin's OK
      for `tests/test_main.c`.
- [ ] Blinding mode — see Kushal's item.

**Everyone**
- [ ] Every PR needs one teammate review **on GitHub** before merging (CONTRIBUTING).
      PR #1 was merged with no GitHub review recorded, so record reviews from now on;
      they are our contribution evidence.

**Not assigned yet** (promised in the README)
- [ ] Python reference implementations under `ref/` (one per module, per CONTRIBUTING).
- [ ] Cross-check keys/ciphertexts against CrypTool / JCrypTool.
- [ ] Benchmarks: keygen and decryption time per key size and decryption mode, cost of each
      countermeasure (needs keygen + all decryption modes).
- [ ] Report and demo script: weak key → attack → hardened key → attack fails, per attack.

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

## Factoring attacks (`atk_fermat`, `atk_pollard_pm1`) — Chandana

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
- Both also handle even N (returns the factor 2).

---

## Decisions log

- 2026-11-29: `bn_modexp` reimplemented over Montgomery multiplication with a branching extra
  reduction, so the timing attack can recover d bit by bit (the earlier version leaked only
  the Hamming weight). The ladder is unchanged. (Yashas)
- 2026-11-29: Hardened keygen does not enforce a minimum key size; small N is reported by the
  key checker instead. (Chandana)
