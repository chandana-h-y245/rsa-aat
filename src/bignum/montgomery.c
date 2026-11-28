/* montgomery.c — OWNER: Yashas G S
 * STUB: replace each body. Keep signatures identical to include/bignum.h. */
#include "bignum.h"

int bn_mont_init(bn_mont_ctx *ctx, const bn_t *m)
{
    (void)ctx;
    (void)m;
    return -1; /* TODO: not implemented */
}

void bn_mont_mul(bn_t *r, const bn_t *a, const bn_t *b, const bn_mont_ctx *ctx)
{
    (void)r;
    (void)a;
    (void)b;
    (void)ctx;
    /* TODO */
}

void bn_modexp_ladder(bn_t *r, const bn_t *base, const bn_t *exp, size_t exp_bits, const bn_mont_ctx *ctx)
{
    (void)r;
    (void)base;
    (void)exp;
    (void)exp_bits;
    (void)ctx;
    /* TODO */
}

