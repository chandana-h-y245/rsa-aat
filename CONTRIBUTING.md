# Team workflow

## Who owns what

| Member | Files | Attack(s) | Countermeasure |
|---|---|---|---|
| Yashas G S | `src/bignum/*`, `src/attacks/timing.c` | Timing side channel | Montgomery ladder, blinding |
| Chandana H Y | `src/keygen/*`, `src/attacks/factoring.c` | Fermat, Pollard p−1 | Hardened keygen checks |
| Kushal Kn | `src/rsa/rsa.c`, `src/attacks/protocol.c` | Håstad, common modulus | e = 65537 + padding, unique N |
| Prathvin | `src/rsa/keycheck.c`, `src/attacks/wiener.c`, `tests/*` | Wiener | d > N^(1/2) check, weak-key checker |

**Only edit files you own.** Need a change in someone else's file? Open an issue or ask them.

## Frozen interfaces

`include/bignum.h`, `include/rsa.h` and `include/attacks.h` are **frozen**. Everyone codes against
these signatures. Changing a signature needs agreement from the whole team first.

Every file in `src/` starts as a stub that compiles. Replace stubs with real code; the build stays green throughout.

## Not blocked by the bignum library

Until `bignum.c` works, prototype your part in Python (built-in big integers) under `ref/`
(`ref/wiener.py`, `ref/miller_rabin.py`, …). When bignum lands, port it to C.
Keep the Python version — it is a reference for testing and for the report.

## Branches and pull requests

```bash
git checkout main && git pull
git checkout -b <name>/<task>        # e.g. chandana/miller-rabin
# ... code ...
make test
git commit -m "keygen: Miller-Rabin with 40 rounds"
git push -u origin <name>/<task>     # then open a Pull Request into main
```

- Never push directly to `main`.
- One teammate reviews each PR before merge; rotate reviewers.
- CI (`.github/workflows/ci.yml`) must pass.
- Small commits with clear messages — the history is our individual-contribution evidence.

## Windows

`make` does not run in plain PowerShell. Build and test in WSL (`wsl --install`) or a Linux VM.
Line endings are forced to LF by `.gitattributes`.

## Weekly routine (30-minute call)

1. Everyone merges the week's PRs.
2. Run `make test` on `main`; note PASS / FAIL / PENDING counts.
3. Fill the LMS **"Who did what this week"** from `git shortlog -sn --since="1 week ago"` and the PR list.
4. Team lead uploads the week's evidence.
