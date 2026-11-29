#!/usr/bin/env python3
"""Reference randomized RSA padding (mirrors rsa_pad / rsa_unpad in src/rsa/rsa.c).

OWNER: Kushal Kn

Simplified PKCS#1 v1.5 type 2 padding for a modulus of k bytes and message M:
    EM = 0x00 || 0x02 || PS || 0x00 || M
where PS is (k - len(M) - 3) nonzero random bytes and len(PS) >= 8, so
len(M) <= k - 11.

Usage:
    python3 ref/padding.py
"""
import math
import secrets
import sys


def pad(msg: bytes, k: int) -> int:
    """Pad msg into k bytes using simplified PKCS#1 v1.5 type 2 and return as int."""
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("msg must be bytes or bytearray")
    msg = bytes(msg)
    if k < 11 or len(msg) > k - 11:
        raise ValueError(f"message too long ({len(msg)} bytes) for k={k} (max {k - 11})")

    ps_len = k - len(msg) - 3
    ps = bytearray()
    while len(ps) < ps_len:
        chunk = secrets.token_bytes(ps_len - len(ps))
        ps.extend(b for b in chunk if b != 0)

    em = b"\x00\x02" + bytes(ps) + b"\x00" + msg
    return int.from_bytes(em, "big")


def unpad(x: int, k: int) -> bytes:
    """Validate and strip simplified PKCS#1 v1.5 type 2 padding from int x."""
    if k < 11 or x < 0:
        raise ValueError("invalid padding")
    try:
        em = x.to_bytes(k, "big")
    except OverflowError:
        raise ValueError("invalid padding") from None

    bad = (em[0] != 0x00) or (em[1] != 0x02)
    sep = em.find(0x00, 2)
    if sep == -1 or sep < 10:
        bad = True
    if bad:
        raise ValueError("invalid padding")
    return em[sep + 1:]


# ---- minimal Miller-Rabin & integer cube root for the Håstad demo ----

_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
)


def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int) -> int:
    while True:
        # Set top bit and low bit so candidate has exact bit length and is odd.
        p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(p):
            return p


def _keygen_e3(bits: int = 512) -> tuple[int, int, int]:
    """Generate a `bits`-bit RSA key (n, e=3, d) with gcd(phi(n), 3) == 1."""
    e = 3
    half = bits // 2
    while True:
        p = _random_prime(half)
        q = _random_prime(bits - half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return n, e, d


def _icbrt(n: int) -> int:
    """Exact floor(n ** (1/3)) for non-negative integer n."""
    if n < 0:
        raise ValueError("negative input")
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        nx = (2 * x + n // (x * x)) // 3
        if nx >= x:
            break
        x = nx
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _hastad_crt(ciphertexts: list[int], moduli: list[int]) -> int:
    """Combine 3 ciphertexts mod n0, n1, n2 via CRT into x mod (n0*n1*n2)."""
    n0, n1, n2 = moduli
    N = n0 * n1 * n2
    N0, N1, N2 = n1 * n2, n0 * n2, n0 * n1
    y0 = pow(N0, -1, n0)
    y1 = pow(N1, -1, n1)
    y2 = pow(N2, -1, n2)
    return (ciphertexts[0] * y0 * N0 + ciphertexts[1] * y1 * N1 + ciphertexts[2] * y2 * N2) % N


def _demo_roundtrip_and_randomness() -> None:
    k = 64  # 512-bit modulus = 64 bytes
    print("=== (a) Round-trip and length boundary checks (k = 64 bytes) ===")
    for length, msg in [
        (0, b""),
        (1, b"A"),
        (k - 11, bytes(range(k - 11))),
    ]:
        em_int = pad(msg, k)
        out = unpad(em_int, k)
        assert len(msg) == length and out == msg
        assert 0 < em_int < (1 << (8 * k))
        # Verify exact wire layout: 0x00 0x02 <nonzero PS> 0x00 <msg>
        em_bytes = em_int.to_bytes(k, "big")
        ps = em_bytes[2 : k - length - 1]
        assert em_bytes[0] == 0x00 and em_bytes[1] == 0x02
        assert len(ps) >= 8 and 0 not in ps
        assert em_bytes[k - length - 1] == 0x00
        print(f"  len={length:2d}: pad -> unpad OK (PS len = {len(ps)})")

    # Check k=11 minimum modulus size (empty message) and embedded 0x00 bytes in msg
    assert unpad(pad(b"", 11), 11) == b""
    assert unpad(pad(b"\x00\xff\x00", k), k) == b"\x00\xff\x00"

    # Check k - 10 is rejected
    too_long = b"X" * (k - 10)
    try:
        pad(too_long, k)
    except ValueError:
        print(f"  len={k - 10:2d}: rejected as expected (len > k - 11)")
    else:
        raise AssertionError(f"expected len={k - 10} to be rejected")

    # Check malformed blocks are rejected uniformly
    valid = pad(b"test", k).to_bytes(k, "big")
    bad_cases = [
        bytes([0x01]) + valid[1:],                # bad leading byte
        bytes([0x00, 0x03]) + valid[2:],          # bad block type
        b"\x00\x02" + b"\x01" * 7 + b"\x00" + b"X" * (k - 10),  # PS < 8 bytes
        b"\x00\x02" + b"\x01" * (k - 2),          # missing 0x00 separator
        (1 << (8 * k)),                           # >= 2^(8k)
    ]
    for case in bad_cases:
        val = case if isinstance(case, int) else int.from_bytes(case, "big")
        try:
            unpad(val, k)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed padding was accepted")
    print("  malformed padding blocks rejected uniformly")

    print("\n=== (b) Randomized padding check ===")
    sample = b"RSA-AAT padding test"
    p1 = pad(sample, k)
    p2 = pad(sample, k)
    assert p1 != p2
    assert unpad(p1, k) == sample and unpad(p2, k) == sample
    print(f"  same message padded twice gives distinct integers:")
    print(f"    pad1 = 0x{p1:0128x}")
    print(f"    pad2 = 0x{p2:0128x}")


def _demo_hastad() -> None:
    print("\n=== (c) Hastad's e=3 broadcast attack: unpadded vs padded ===")
    bits = 512
    k = bits // 8
    keys = [_keygen_e3(bits) for _ in range(3)]
    moduli = [n for n, _, _ in keys]
    # Pairwise coprime moduli are required for CRT
    assert math.gcd(moduli[0], moduli[1]) == 1
    assert math.gcd(moduli[0], moduli[2]) == 1
    assert math.gcd(moduli[1], moduli[2]) == 1

    secret_msg = b"Meet at dawn - RSA secret"
    m_raw = int.from_bytes(secret_msg, "big")

    # (i) Without padding: same m^3 mod n_i for all 3 recipients
    c_unpadded = [pow(m_raw, 3, n) for n in moduli]
    x_unpadded = _hastad_crt(c_unpadded, moduli)
    root_unpadded = _icbrt(x_unpadded)
    exact_unpadded = (root_unpadded ** 3 == x_unpadded)
    recovered_bytes = root_unpadded.to_bytes((root_unpadded.bit_length() + 7) // 8, "big")
    print(f"  Original message : {secret_msg!r}")
    print(f"  (i)  Without padding:")
    print(f"       CRT integer is exact cube? {exact_unpadded}")
    print(f"       Recovered bytes          : {recovered_bytes!r}")
    assert exact_unpadded and recovered_bytes == secret_msg

    # (ii) With randomized padding: each recipient gets a distinct padded integer
    padded = [pad(secret_msg, k) for _ in range(3)]
    c_padded = [pow(m_i, 3, n) for m_i, n in zip(padded, moduli)]
    # Sanity-check legitimate decryption with each private key still recovers secret_msg
    for c_i, (n, _, d) in zip(c_padded, keys):
        assert unpad(pow(c_i, d, n), k) == secret_msg

    x_padded = _hastad_crt(c_padded, moduli)
    root_padded = _icbrt(x_padded)
    exact_padded = (root_padded ** 3 == x_padded)
    try:
        unpad(root_padded, k)
        unpad_ok = True
    except ValueError:
        unpad_ok = False
    print(f"  (ii) With randomized padding:")
    print(f"       CRT integer is exact cube? {exact_padded}")
    print(f"       icbrt(CRT) valid padding?  {unpad_ok}")
    print(f"       icbrt(CRT) hex (garbage) : 0x{root_padded:x}")
    assert not exact_padded and not unpad_ok


def main() -> int:
    _demo_roundtrip_and_randomness()
    _demo_hastad()
    print("\nAll padding reference checks and demos passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
