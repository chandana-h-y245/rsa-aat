/* bignum.c — OWNER: Yashas G S
 * STUB: replace each body. Keep signatures identical to include/bignum.h. */
#include "bignum.h"

void bn_zero(bn_t *a)
{
    (void)a;
    /* TODO */
}

void bn_from_u64(bn_t *a, uint64_t v)
{
    (void)a;
    (void)v;
    /* TODO */
}

int bn_from_hex(bn_t *a, const char *hex)
{
    (void)a;
    (void)hex;
    return -1; /* TODO: not implemented */
}

int bn_to_hex(const bn_t *a, char *out, size_t cap)
{
    (void)a;
    (void)out;
    (void)cap;
    return -1; /* TODO: not implemented */
}

void bn_from_bytes(bn_t *a, const uint8_t *buf, size_t len)
{
    (void)a;
    (void)buf;
    (void)len;
    /* TODO */
}

int bn_to_bytes(const bn_t *a, uint8_t *buf, size_t len)
{
    (void)a;
    (void)buf;
    (void)len;
    return -1; /* TODO: not implemented */
}

void bn_copy(bn_t *dst, const bn_t *src)
{
    (void)dst;
    (void)src;
    /* TODO */
}

int bn_cmp(const bn_t *a, const bn_t *b)
{
    (void)a;
    (void)b;
    return -1; /* TODO: not implemented */
}

int bn_is_zero(const bn_t *a)
{
    (void)a;
    return -1; /* TODO: not implemented */
}

int bn_is_odd(const bn_t *a)
{
    (void)a;
    return -1; /* TODO: not implemented */
}

size_t bn_bits(const bn_t *a)
{
    (void)a;
    return 0; /* TODO */
}

int bn_test_bit(const bn_t *a, size_t i)
{
    (void)a;
    (void)i;
    return -1; /* TODO: not implemented */
}

uint64_t bn_to_u64(const bn_t *a)
{
    (void)a;
    return 0; /* TODO */
}

void bn_add(bn_t *r, const bn_t *a, const bn_t *b)
{
    (void)r;
    (void)a;
    (void)b;
    /* TODO */
}

int bn_sub(bn_t *r, const bn_t *a, const bn_t *b)
{
    (void)r;
    (void)a;
    (void)b;
    return -1; /* TODO: not implemented */
}

void bn_mul(bn_t *r, const bn_t *a, const bn_t *b)
{
    (void)r;
    (void)a;
    (void)b;
    /* TODO */
}

int bn_divmod(bn_t *q, bn_t *r, const bn_t *a, const bn_t *b)
{
    (void)q;
    (void)r;
    (void)a;
    (void)b;
    return -1; /* TODO: not implemented */
}

int bn_mod(bn_t *r, const bn_t *a, const bn_t *m)
{
    (void)r;
    (void)a;
    (void)m;
    return -1; /* TODO: not implemented */
}

void bn_shl(bn_t *r, const bn_t *a, size_t k)
{
    (void)r;
    (void)a;
    (void)k;
    /* TODO */
}

void bn_shr(bn_t *r, const bn_t *a, size_t k)
{
    (void)r;
    (void)a;
    (void)k;
    /* TODO */
}

void bn_gcd(bn_t *g, const bn_t *a, const bn_t *b)
{
    (void)g;
    (void)a;
    (void)b;
    /* TODO */
}

void bn_egcd(bn_t *g, bn_t *x, int *x_neg, bn_t *y, int *y_neg, const bn_t *a, const bn_t *b)
{
    (void)g;
    (void)x;
    (void)x_neg;
    (void)y;
    (void)y_neg;
    (void)a;
    (void)b;
    /* TODO */
}

int bn_modinv(bn_t *r, const bn_t *a, const bn_t *m)
{
    (void)r;
    (void)a;
    (void)m;
    return -1; /* TODO: not implemented */
}

void bn_isqrt(bn_t *r, const bn_t *a)
{
    (void)r;
    (void)a;
    /* TODO */
}

void bn_iroot(bn_t *r, const bn_t *a, unsigned k)
{
    (void)r;
    (void)a;
    (void)k;
    /* TODO */
}

void bn_modexp(bn_t *r, const bn_t *base, const bn_t *exp, const bn_t *m)
{
    (void)r;
    (void)base;
    (void)exp;
    (void)m;
    /* TODO */
}

int bn_rand_bits(bn_t *a, size_t bits, int set_top, int set_odd)
{
    (void)a;
    (void)bits;
    (void)set_top;
    (void)set_odd;
    return -1; /* TODO: not implemented */
}

int bn_rand_range(bn_t *a, const bn_t *lo, const bn_t *hi)
{
    (void)a;
    (void)lo;
    (void)hi;
    return -1; /* TODO: not implemented */
}

