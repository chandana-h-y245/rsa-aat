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

int rsa_keygen(rsa_priv *key, const rsa_keygen_cfg *cfg)
{
    (void)key;
    (void)cfg;
    return -1; /* TODO: not implemented */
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
    (void)pub;
    (void)key;
    /* TODO */
}

