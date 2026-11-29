# Faculty demonstration — presenter's guide

About 15 minutes, run live from one laptop. Everything below has been run end to end.

---

## 1. Before the session (do this the night before, and again 10 minutes before)

You need a Linux terminal with `gcc`, `make` and `python3`:

- **Linux / macOS:** a normal terminal.
- **Windows:** use **WSL** (Ubuntu), not PowerShell. One-time setup in an *administrator*
  PowerShell: `wsl --install`, restart, then in the Ubuntu window:
  `sudo apt update && sudo apt install -y build-essential python3 git`.

Then, in that terminal:

```bash
git clone https://github.com/chandana-h-y245/rsa-aat.git    # first time only
cd rsa-aat
git checkout main && git pull
make clean && make && make vectors
make test          # expect: 1024 passed, 0 failed, 0 pending
make demo          # expect, at the end: "Every result was as expected."
```

Then:

- Close other programs and plug the laptop in. The timing attack measures nanoseconds, so a
  busy or battery-saving machine adds noise.
- Make the terminal font large (Ctrl + / Ctrl Shift +) so the room can read it.
- Save a backup run in case anything goes wrong live: `./build/demo > demo_backup.txt`.
- Run `make bench` once and keep the table (it is also the report's benchmark table).

---

## 2. The demonstration (what to type and what to say)

| Time | Type | Say / point at |
|---|---|---|
| 1 min | — | RSA's mathematics is secure. It breaks in practice because of bad parameter choices or careless implementation. A weak key still encrypts and decrypts correctly, so ordinary testing cannot notice. We built RSA from scratch in C (no crypto libraries), made every parameter configurable, broke the weak settings, and showed the fixes. |
| 2 min | `make test` | 1024 checks pass: about 1000 big-number results checked against Python's integers, encryption/decryption in all 5 modes, and a test for every attack (weak key breaks, hardened key survives). |
| 10 min | `./build/demo --pause` | Press **Enter** between attacks. Every section has the same shape: **weak key → the attack reads the secret message "attack at dawn" → hardened key → the attack fails.** Talking points per section are below. |
| 2 min | `make bench` | The cost of each fix: CRT decryption is about 4× faster than plain; the constant-time ladder and blinding cost some speed but stop the timing attack. |
| rest | — | Questions. If asked for proof of correctness: `python3 ref/fermat.py --demo` (or any `ref/*.py --demo`), and the OpenSSL cross-check below. |

To show one attack again: `./build/demo fermat` (sections: `wiener fermat pollard rho
hastad common timing keycheck`).

### Talking points per section (`./build/demo --pause`)

1. **Wiener (presenter: Prathvin).** A small d makes decryption fast, but the continued
   fraction of e/N reveals d from the *public key alone* in well under a millisecond. Fix:
   d > √N; the hardened key's d is about as long as N and the attack finds nothing.
2. **Fermat (Chandana).** If p and q are close, N is almost a square: here p − q is only a
   few bits and N factors in 1 step. Fix: |p − q| > 2^(bits/2 − 100); the attack gives up
   after a million steps.
3. **Pollard p − 1 (Chandana).** If p − 1 is made of small primes, a^M − 1 shares the factor
   p with N. Factored in about 0.1 s. Fix: p − 1 has a large prime factor (our hardened
   primes are p = 2kr + 1 with a large prime r).
4. **Direct factoring (Chandana).** Pollard's rho needs no special weakness, only a small
   key: 64-bit in ~0.02 s, 80-bit ~0.3 s, 96-bit ~1–3 s. Every 16 extra bits costs ~16× more,
   so 2048 bits is far out of reach (the attack finds nothing).
5. **Håstad (Kushal).** The same message sent with e = 3 to three people: the CRT gives m³
   exactly and a cube root gives m, with no private key. Fix: randomized padding (each copy
   differs, the cube root is not exact) and e = 65537; hardened key generation rejects e = 3.
6. **Common modulus (Kushal).** Two users share N with exponents 65537 and 65539: extended
   Euclid gives a·e1 + b·e2 = 1, and c1^a · c2^b = m. Fix: a unique N per user (the attack
   then produces garbage).
7. **Timing (Yashas).** Square-and-multiply does extra work for each 1-bit of d, and every
   Montgomery product sometimes needs an extra subtraction. Timing 5000 decryptions recovers
   the whole d bit by bit. Against the constant-time Montgomery ladder about half the bits
   come out wrong: no better than guessing. (Shown on a 64-bit key: the signal is a few
   nanoseconds per operation.)
8. **Weak-key checker (Prathvin).** Every weak key is flagged with the reason; the hardened
   2048-bit key reports "no weaknesses found". This is the prevention step.

---

## 3. If something goes wrong

- **The timing section says "attack did not succeed this run".** The machine is too busy.
  Close other programs and run `./build/demo timing` again (it already retries 3 times).
  Explain that timing attacks are statistical and machine-dependent, which is why the test
  uses a reduced key size.
- **`make` fails or nothing runs.** Show `demo_backup.txt` (saved above) and explain from it.
- **Windows: "make: command not found".** You are in PowerShell; open the Ubuntu (WSL)
  terminal instead.
- **Any section prints "unexpected".** Re-run that section by name. Everything was checked
  end to end, so this should only happen through machine noise in the timing section.

---

## 4. Evidence you can quote

- **Correctness:** 1024 automated checks; about 1000 big-number results match Python; every
  attack has a Python reference in `ref/` that gives identical results to the C code.
- **Independent cross-check (OpenSSL 3.0):** 18 keys generated by our code (512–2048 bits,
  normal and hardened) are accepted by `openssl rsa -check`; on each, our raw RSA ciphertext is
  identical to OpenSSL's and OpenSSL decrypts ours. OpenSSL-generated keys decrypt correctly
  with our code in all 5 modes (9/9).
- **Fault-attack defence:** with a deliberately corrupted CRT key, plain CRT outputs a wrong
  result that leaks a prime factor; CRT-with-verify refuses to output it.
