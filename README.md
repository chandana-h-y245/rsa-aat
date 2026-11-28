# RSA from First Principles in C — Cryptography AAT

Implement RSA with no libraries, vary its parameters, break the weak settings, fix them.

## Who owns what

| Member | Files | Attack(s) | Countermeasure |
|---|---|---|---|
| Yashas G S | `src/bignum/*`, `src/attacks/timing.c` | Timing side channel | Montgomery ladder, blinding |
| Chandana H Y | `src/keygen/*`, `src/attacks/factoring.c` | Fermat, Pollard p−1 | Hardened keygen checks |
| Kushal Kn | `src/rsa/rsa.c`, `src/attacks/protocol.c` | Håstad, common modulus | e = 65537 + padding, unique N |
| Prathvin | `src/rsa/keycheck.c`, `src/attacks/wiener.c`, `tests/*` | Wiener | d > N^½ check, weak-key checker |

**Only edit files you own.** Need a change in someone else's file? Open an issue or ask them.

## The rule that makes parallel work possible

`include/bignum.h`, `include/rsa.h` and `include/attacks.h` are **frozen**. Everyone codes against
these signatures. A signature change needs agreement from the whole team in the group chat first.

Every file in `src/` is currently a stub that compiles. Replace stubs with real code; the build stays green the whole time.

## Not blocked by the bignum library

Until `bignum.c` works, prototype your attack in Python (built-in big integers) in `ref/`:
`ref/wiener.py`, `ref/fermat.py`, etc. When bignum lands, port it to C line by line.
Keep the Python version — it doubles as a reference for the report.

## Workflow

```bash
git checkout -b <yourname>/<feature>     # e.g. chandana/miller-rabin
# ... code ...
make test                                # PASS / FAIL / PENDING per test
git commit -m "keygen: Miller-Rabin with 40 rounds"
git push -u origin chandana/miller-rabin # open a Pull Request into main
```

- One teammate reviews each PR before merge (rotate reviewers).
- Never push directly to `main`. CI (`.github/workflows/ci.yml`) must pass.
- Small commits with clear messages — the commit history is our individual-contribution evidence.

## Weekly routine (Sunday, 30 min call)

1. Everyone merges their week's PRs.
2. `make test` on `main`; note PASS/FAIL/PENDING counts.
3. Fill the LMS **"Who did what this week"** from `git shortlog -sn --since="1 week ago"` plus the PR list.
4. Team lead uploads the week's evidence.

## Build

```bash
make            # build
make vectors    # regenerate bignum test vectors (needs python3)
make test       # run all tests
```
