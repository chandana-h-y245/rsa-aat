/* keygen.c — OWNER: Chandana H Y
 * STUB: replace each body. Keep signatures identical to include/rsa.h. */
#include "rsa.h"

int rsa_is_probable_prime(const bn_t *n, int rounds)
{
    (void)n;
    (void)rounds;
    return -1; /* TODO: not implemented */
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

