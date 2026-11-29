/* keygen.c — OWNER: Chandana H Y
 *
 * Prime generation (Miller-Rabin) and RSA key generation, including the
 * deliberately weak key modes used by the attack demonstrations and the
 * hardened mode that avoids every one of those weaknesses.
 */
#include "rsa.h"

/* ------------------------------------------------------------------ */
/* small primes and trial division                                      */
/* ------------------------------------------------------------------ */

#define SMALL_PRIME_LIMIT 2000

static uint32_t small_primes[400];
static size_t n_small_primes;

/* Sieve of Eratosthenes up to SMALL_PRIME_LIMIT, built on first use. */
static void init_small_primes(void)
{
    static unsigned char composite[SMALL_PRIME_LIMIT + 1];
    if (n_small_primes)
        return;
    for (uint32_t i = 2; i <= SMALL_PRIME_LIMIT; i++) {
        if (composite[i])
            continue;
        small_primes[n_small_primes++] = i;
        for (uint32_t j = i * i; j <= SMALL_PRIME_LIMIT; j += i)
            composite[j] = 1;
    }
}

/* n mod d for a small d (short division, no bn_t temporaries). */
static uint32_t mod_small(const bn_t *n, uint32_t d)
{
    uint64_t r = 0;
    for (size_t i = n->n; i-- > 0;)
        r = ((r << 32) | n->limb[i]) % d;
    return (uint32_t)r;
}

/* ------------------------------------------------------------------ */
/* Miller-Rabin                                                         */
/* ------------------------------------------------------------------ */

/* Probabilistic primality test: 1 = probably prime, 0 = composite.
 * Trial division by the primes below 2000 first (rejects most random
 * candidates cheaply), then `rounds` Miller-Rabin rounds with random
 * bases in [2, n-2]. A composite survives one round with probability
 * <= 1/4, so 40 rounds give an error bound of 2^-80. rounds <= 0 means 40.
 *
 * Note: uses bn_modexp, which is deliberately variable-time (see bignum.c),
 * so the candidate primes leak through timing on a shared machine. That is
 * acceptable for this course project but not for production keys. */
int rsa_is_probable_prime(const bn_t *n, int rounds)
{
    if (rounds <= 0)
        rounds = 40;
    init_small_primes();

    if (bn_bits(n) <= 32) {
        /* small n: exact answer by trial division */
        uint64_t v = bn_to_u64(n);
        if (v < 2)
            return 0;
        for (uint64_t d = 2; d * d <= v; d++)
            if (v % d == 0)
                return 0;
        return 1;
    }
    for (size_t i = 0; i < n_small_primes; i++)
        if (mod_small(n, small_primes[i]) == 0)
            return 0; /* n > 2^32 so n != small_primes[i] */

    /* n - 1 = 2^s * d with d odd */
    bn_t one, two, nm1, d, a, x;
    bn_from_u64(&one, 1);
    bn_from_u64(&two, 2);
    bn_sub(&nm1, n, &one);
    size_t s = 0;
    while (!bn_test_bit(&nm1, s))
        s++;
    bn_shr(&d, &nm1, s);

    for (int r = 0; r < rounds; r++) {
        if (bn_rand_range(&a, &two, &nm1) != 0) /* a in [2, n-2] */
            return -1;
        bn_modexp(&x, &a, &d, n);
        if (bn_cmp(&x, &one) == 0 || bn_cmp(&x, &nm1) == 0)
            continue;
        int witness = 1;
        for (size_t i = 1; i < s; i++) {
            bn_mul(&x, &x, &x);
            bn_mod(&x, &x, n);
            if (bn_cmp(&x, &nm1) == 0) {
                witness = 0;
                break;
            }
            if (bn_cmp(&x, &one) == 0)
                break; /* nontrivial square root of 1: composite */
        }
        if (witness)
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* prime generation                                                     */
/* ------------------------------------------------------------------ */

#define KEYGEN_MIN_BITS 32
#define KEYGEN_MAX_BITS 4096
#define KEYGEN_HARDENED_MIN_E 65537

/* a |= 2^i */
static void set_bit(bn_t *a, size_t i)
{
    if (!bn_test_bit(a, i)) {
        bn_t t;
        bn_from_u64(&t, 1);
        bn_shl(&t, &t, i);
        bn_add(a, a, &t);
    }
}

/* gcd(e, p - 1) == 1 (always true when e is NULL) */
static int coprime_to_pm1(const bn_t *p, const bn_t *e)
{
    bn_t one, pm1, g;
    if (!e)
        return 1;
    bn_from_u64(&one, 1);
    bn_sub(&pm1, p, &one);
    bn_gcd(&g, e, &pm1);
    return bn_cmp(&g, &one) == 0;
}

/* Random prime of exactly `bits` bits with its top TWO bits set, so that
 * the product of two such primes has exactly bits_p + bits_q bits.
 * Rejects p with gcd(e, p-1) != 1. 0 ok, -1 on a randomness failure. */
static int gen_prime(bn_t *p, size_t bits, const bn_t *e)
{
    for (;;) {
        if (bn_rand_bits(p, bits, 1, 1) != 0)
            return -1;
        if (bits >= 2)
            set_bit(p, bits - 2);
        int r = rsa_is_probable_prime(p, 0);
        if (r < 0)
            return -1;
        if (r == 1 && coprime_to_pm1(p, e))
            return 0;
    }
}

/* Hardened prime: p = 2*k*r + 1 with r a random prime of about 3/4 of
 * p's size, so p - 1 has a prime factor far too large for Pollard p-1
 * (the "strong prime" countermeasure). Same size rule as gen_prime. */
static int gen_prime_hardened(bn_t *p, size_t bits, const bn_t *e)
{
    size_t rbits = bits - bits / 4;
    bn_t r, r2, lo, hi, kmin, kmax, k, one, t;
    bn_from_u64(&one, 1);

    /* p in [3 * 2^(bits-2), 2^bits) */
    bn_from_u64(&lo, 3);
    bn_shl(&lo, &lo, bits - 2);
    bn_from_u64(&hi, 1);
    bn_shl(&hi, &hi, bits);

    for (;;) {
        if (bn_rand_bits(&r, rbits, 1, 1) != 0)
            return -1;
        int pr = rsa_is_probable_prime(&r, 0);
        if (pr < 0)
            return -1;
        if (pr == 0)
            continue;
        /* k in [ceil((lo-1)/2r), floor((hi-2)/2r)] */
        bn_add(&r2, &r, &r);
        bn_sub(&t, &lo, &one);
        bn_add(&t, &t, &r2);
        bn_sub(&t, &t, &one);
        bn_divmod(&kmin, NULL, &t, &r2);
        bn_sub(&t, &hi, &one);
        bn_sub(&t, &t, &one);
        bn_divmod(&kmax, NULL, &t, &r2);
        bn_add(&kmax, &kmax, &one); /* exclusive upper bound */
        if (bn_cmp(&kmin, &kmax) >= 0)
            return -1; /* bits too small for this construction */

        for (size_t tries = 0; tries < 20 * bits; tries++) {
            if (bn_rand_range(&k, &kmin, &kmax) != 0)
                return -1;
            bn_mul(p, &k, &r2);
            bn_add(p, p, &one);
            int r3 = rsa_is_probable_prime(p, 0);
            if (r3 < 0)
                return -1;
            if (r3 == 1 && coprime_to_pm1(p, e))
                return 0;
        }
        /* unlucky r: pick another */
    }
}

/* ------------------------------------------------------------------ */
/* key assembly                                                         */
/* ------------------------------------------------------------------ */

/* phi = (p-1)(q-1) */
static void euler_phi(bn_t *phi, const bn_t *p, const bn_t *q)
{
    bn_t one, pm1, qm1;
    bn_from_u64(&one, 1);
    bn_sub(&pm1, p, &one);
    bn_sub(&qm1, q, &one);
    bn_mul(phi, &pm1, &qm1);
}

/* Fill n, p, q (p > q), e, d, CRT values and bits from p, q and either e
 * (d = e^-1 mod phi) or d (e = d^-1 mod phi) — exactly one of e/d given.
 * Returns -1 if the given exponent is not invertible mod phi. */
static int assemble_key(rsa_priv *key, const bn_t *p_in, const bn_t *q_in,
                        const bn_t *e, const bn_t *d)
{
    bn_t p, q, phi, one, t;
    bn_from_u64(&one, 1);
    if (bn_cmp(p_in, q_in) >= 0) {
        bn_copy(&p, p_in);
        bn_copy(&q, q_in);
    } else {
        bn_copy(&p, q_in);
        bn_copy(&q, p_in);
    }
    euler_phi(&phi, &p, &q);

    if (e) {
        if (bn_modinv(&key->d, e, &phi) != 0)
            return -1;
        bn_copy(&key->e, e);
    } else {
        if (bn_modinv(&key->e, d, &phi) != 0)
            return -1;
        bn_copy(&key->d, d);
    }
    bn_mul(&key->n, &p, &q);
    bn_copy(&key->p, &p);
    bn_copy(&key->q, &q);
    bn_sub(&t, &p, &one);
    bn_mod(&key->dp, &key->d, &t);
    bn_sub(&t, &q, &one);
    bn_mod(&key->dq, &key->d, &t);
    if (bn_modinv(&key->qinv, &q, &p) != 0)
        return -1;
    key->bits = bn_bits(&key->n);
    return 0;
}

/* Hardened-mode acceptance checks (README countermeasures):
 *   |p - q| > 2^(bits/2 - 100)   defeats Fermat
 *   d > N^(1/2)                  defeats Wiener
 * (p-1 and q-1 already have large prime factors by construction, and the
 * public exponent was checked by the caller.) */
static int hardened_ok(const rsa_priv *key)
{
    bn_t diff, lim, root;
    if (bn_cmp(&key->p, &key->q) >= 0)
        bn_sub(&diff, &key->p, &key->q);
    else
        bn_sub(&diff, &key->q, &key->p);
    bn_from_u64(&lim, 1);
    if (key->bits / 2 > 100)
        bn_shl(&lim, &lim, key->bits / 2 - 100);
    if (bn_cmp(&diff, &lim) <= 0)
        return 0;
    bn_isqrt(&root, &key->n);
    return bn_cmp(&key->d, &root) > 0;
}

/* ------------------------------------------------------------------ */
/* rsa_keygen                                                           */
/* ------------------------------------------------------------------ */

/* Generate a key of exactly cfg->bits bits (KEYGEN_MIN_BITS..KEYGEN_MAX_BITS;
 * the intended range is 256..2048). The two primes have ceil(bits/2) and
 * floor(bits/2) bits; d = e^-1 mod phi(N).
 *
 * cfg->e: odd public exponent >= 3; 0 means 65537 (or, with weak_small_d,
 *         "derive e from a small d").
 * hardened: ignores every weak_* flag, requires e >= 65537 (-1 otherwise),
 *         builds both primes with a large prime factor in p-1, and accepts
 *         the key only if |p-q| > 2^(bits/2-100) and d > N^(1/2).
 *         Key SIZE is not enforced here (the key checker flags small N).
 *
 * Returns 0 on success, -1 on invalid configuration or a randomness
 * failure. */
int rsa_keygen(rsa_priv *key, const rsa_keygen_cfg *cfg)
{
    if (!key || !cfg || cfg->bits < KEYGEN_MIN_BITS || cfg->bits > KEYGEN_MAX_BITS)
        return -1;

    int weak = !cfg->hardened &&
               (cfg->weak_small_d || cfg->weak_close_pq || cfg->weak_smooth_pm1);
    uint64_t e64 = cfg->e;
    if (e64 == 0 && !(weak && cfg->weak_small_d))
        e64 = 65537;
    if (e64 != 0 && (e64 < 3 || (e64 & 1) == 0))
        return -1;
    if (cfg->hardened && e64 < KEYGEN_HARDENED_MIN_E)
        return -1;
    if (weak)
        return -1; /* weak modes: next step */

    size_t pbits = (cfg->bits + 1) / 2, qbits = cfg->bits / 2;
    bn_t e, p, q;
    bn_from_u64(&e, e64);

    for (;;) {
        if (cfg->hardened) {
            if (gen_prime_hardened(&p, pbits, &e) || gen_prime_hardened(&q, qbits, &e))
                return -1;
        } else {
            if (gen_prime(&p, pbits, &e) || gen_prime(&q, qbits, &e))
                return -1;
        }
        if (bn_cmp(&p, &q) == 0)
            continue;
        if (assemble_key(key, &p, &q, &e, NULL) != 0)
            continue;
        if (key->bits != cfg->bits)
            continue; /* cannot happen with the top-two-bits rule */
        if (cfg->hardened && !hardened_ok(key))
            continue;
        return 0;
    }
}

int rsa_keygen_shared_modulus(rsa_priv *key, const rsa_priv *base, uint64_t e)
{
    (void)key;
    (void)base;
    (void)e;
    return -1; /* TODO: not implemented */
}

void rsa_pub_from_priv(rsa_pub *pub, const rsa_priv *key)
{
    bn_copy(&pub->n, &key->n);
    bn_copy(&pub->e, &key->e);
}
