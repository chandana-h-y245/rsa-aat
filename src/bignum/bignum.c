/* bignum.c — OWNER: Yashas G S
 *
 * Fixed-capacity arbitrary-precision unsigned integers.
 * Representation: 32-bit limbs, little-endian, a->n = number of used limbs,
 * always normalised (no leading zero limbs, zero has n == 0). Limbs at
 * index >= n are never read, so they may hold garbage.
 *
 * Every function allows its output to alias any input: results are built
 * in local temporaries and copied out at the end.
 *
 * Capacity: BN_MAX_LIMBS = 136 limbs (4352 bits). Results that would not
 * fit are truncated modulo 2^4352; see the per-function comments.
 *
 * C11 + libc only. Limb arithmetic uses uint64_t intermediates.
 */
#include "bignum.h"

#include <stdio.h>

/* ------------------------------------------------------------------ */
/* internal helpers                                                     */
/* ------------------------------------------------------------------ */

/* Strip leading zero limbs so that zero has n == 0. */
static void bn_norm(bn_t *a)
{
    while (a->n > 0 && a->limb[a->n - 1] == 0)
        a->n--;
}

/* Number of significant bits in a single limb (0 for 0). */
static unsigned limb_bits(uint32_t x)
{
    unsigned b = 0;
    while (x) {
        b++;
        x >>= 1;
    }
    return b;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* ------------------------------------------------------------------ */
/* construction / conversion                                            */
/* ------------------------------------------------------------------ */

void bn_zero(bn_t *a)
{
    a->n = 0;
}

void bn_from_u64(bn_t *a, uint64_t v)
{
    a->limb[0] = (uint32_t)v;
    a->limb[1] = (uint32_t)(v >> 32);
    a->n = 2;
    bn_norm(a);
}

/* Accepts [0x|0X]?[0-9a-fA-F]+. Leading zeros are allowed. On error a is
 * left unchanged. Fails if the value does not fit in BN_MAX_LIMBS limbs. */
int bn_from_hex(bn_t *a, const char *hex)
{
    if (!hex)
        return -1;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X'))
        hex += 2;

    size_t len = 0;
    while (hex[len]) {
        if (hex_val(hex[len]) < 0)
            return -1;
        len++;
    }
    if (len == 0)
        return -1;

    /* skip leading zeros so they never count against capacity */
    while (len > 1 && hex[0] == '0') {
        hex++;
        len--;
    }
    if (len > (size_t)BN_MAX_LIMBS * 8)
        return -1;

    bn_t t;
    t.n = (len + 7) / 8;
    for (size_t i = 0; i < t.n; i++)
        t.limb[i] = 0;
    for (size_t i = 0; i < len; i++) {
        /* i-th digit counting from the least significant end */
        uint32_t d = (uint32_t)hex_val(hex[len - 1 - i]);
        t.limb[i / 8] |= d << (4 * (i % 8));
    }
    bn_norm(&t);
    bn_copy(a, &t);
    return 0;
}

/* Lowercase, no leading zeros, "0" for zero (matches Python format(x, "x")). */
int bn_to_hex(const bn_t *a, char *out, size_t cap)
{
    static const char digits[] = "0123456789abcdef";
    if (!out)
        return -1;
    if (a->n == 0) {
        if (cap < 2)
            return -1;
        out[0] = '0';
        out[1] = '\0';
        return 0;
    }
    size_t nd = ((size_t)a->n - 1) * 8 + (limb_bits(a->limb[a->n - 1]) + 3) / 4;
    if (cap < nd + 1)
        return -1;
    for (size_t i = 0; i < nd; i++) {
        uint32_t d = (a->limb[i / 8] >> (4 * (i % 8))) & 0xF;
        out[nd - 1 - i] = digits[d];
    }
    out[nd] = '\0';
    return 0;
}

/* Big-endian bytes. If the value exceeds BN_MAX_LIMBS limbs only the low
 * BN_MAX_LIMBS*4 bytes are kept (i.e. the value is taken mod 2^4352). */
void bn_from_bytes(bn_t *a, const uint8_t *buf, size_t len)
{
    bn_t t;
    size_t maxb = (size_t)BN_MAX_LIMBS * 4;
    if (len > maxb) {
        buf += len - maxb;
        len = maxb;
    }
    t.n = (len + 3) / 4;
    for (size_t i = 0; i < t.n; i++)
        t.limb[i] = 0;
    for (size_t i = 0; i < len; i++) {
        /* i-th byte from the least significant end */
        t.limb[i / 4] |= (uint32_t)buf[len - 1 - i] << (8 * (i % 4));
    }
    bn_norm(&t);
    bn_copy(a, &t);
}

/* Big-endian, left-padded with zeros to exactly len bytes. -1 if a does
 * not fit in len bytes. */
int bn_to_bytes(const bn_t *a, uint8_t *buf, size_t len)
{
    size_t need = (bn_bits(a) + 7) / 8;
    if (need > len)
        return -1;
    for (size_t i = 0; i < len; i++) {
        uint8_t v = 0;
        if (i < need)
            v = (uint8_t)(a->limb[i / 4] >> (8 * (i % 4)));
        buf[len - 1 - i] = v;
    }
    return 0;
}

void bn_copy(bn_t *dst, const bn_t *src)
{
    if (dst == src)
        return;
    for (size_t i = 0; i < src->n; i++)
        dst->limb[i] = src->limb[i];
    dst->n = src->n;
}

/* ------------------------------------------------------------------ */
/* inspection                                                           */
/* ------------------------------------------------------------------ */

int bn_cmp(const bn_t *a, const bn_t *b)
{
    if (a->n != b->n)
        return a->n > b->n ? 1 : -1;
    for (size_t i = a->n; i-- > 0;) {
        if (a->limb[i] != b->limb[i])
            return a->limb[i] > b->limb[i] ? 1 : -1;
    }
    return 0;
}

int bn_is_zero(const bn_t *a)
{
    return a->n == 0;
}

int bn_is_odd(const bn_t *a)
{
    return a->n > 0 && (a->limb[0] & 1u);
}

size_t bn_bits(const bn_t *a)
{
    if (a->n == 0)
        return 0;
    return ((size_t)a->n - 1) * 32 + limb_bits(a->limb[a->n - 1]);
}

int bn_test_bit(const bn_t *a, size_t i)
{
    if (i / 32 >= a->n)
        return 0;
    return (int)((a->limb[i / 32] >> (i % 32)) & 1u);
}

uint64_t bn_to_u64(const bn_t *a)
{
    uint64_t v = 0;
    if (a->n > 0) v = a->limb[0];
    if (a->n > 1) v |= (uint64_t)a->limb[1] << 32;
    return v;
}

/* r = a + b. A carry out of limb BN_MAX_LIMBS-1 is dropped (mod 2^4352). */
void bn_add(bn_t *r, const bn_t *a, const bn_t *b)
{
    size_t n = a->n > b->n ? a->n : b->n;
    uint64_t carry = 0;
    /* Same-index read-before-write, so in-place aliasing is safe. */
    for (size_t i = 0; i < n; i++) {
        uint64_t s = carry;
        if (i < a->n) s += a->limb[i];
        if (i < b->n) s += b->limb[i];
        r->limb[i] = (uint32_t)s;
        carry = s >> 32;
    }
    if (carry && n < BN_MAX_LIMBS)
        r->limb[n++] = (uint32_t)carry;
    r->n = n;
    bn_norm(r);
}

/* r = a - b. Returns -1 and leaves r unchanged if a < b. */
int bn_sub(bn_t *r, const bn_t *a, const bn_t *b)
{
    if (bn_cmp(a, b) < 0)
        return -1;
    size_t n = a->n;
    uint64_t borrow = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t d = (uint64_t)a->limb[i] - borrow;
        if (i < b->n) d -= b->limb[i];
        r->limb[i] = (uint32_t)d;
        borrow = (d >> 32) & 1u; /* wrapped below zero */
    }
    r->n = n;
    bn_norm(r);
    return 0;
}

/* r = a * b, schoolbook O(n^2). Each step computes
 *   t[i+j] + a[i]*b[j] + carry <= (2^32-1) + (2^32-1)^2 + (2^32-1) = 2^64-1
 * so a uint64_t accumulator never overflows. The full product is formed in
 * a 2*BN_MAX_LIMBS buffer; limbs past BN_MAX_LIMBS are dropped (mod 2^4352),
 * so callers must keep a->n + b->n <= BN_MAX_LIMBS for an exact result. */
void bn_mul(bn_t *r, const bn_t *a, const bn_t *b)
{
    uint32_t t[2 * BN_MAX_LIMBS];
    size_t n = a->n + b->n;
    if (a->n == 0 || b->n == 0) {
        bn_zero(r);
        return;
    }
    for (size_t i = 0; i < n; i++)
        t[i] = 0;
    for (size_t i = 0; i < a->n; i++) {
        uint64_t carry = 0;
        uint64_t ai = a->limb[i];
        for (size_t j = 0; j < b->n; j++) {
            uint64_t s = (uint64_t)t[i + j] + ai * b->limb[j] + carry;
            t[i + j] = (uint32_t)s;
            carry = s >> 32;
        }
        t[i + b->n] = (uint32_t)carry;
    }
    if (n > BN_MAX_LIMBS)
        n = BN_MAX_LIMBS;
    /* a and b are no longer read, so writing r is safe even if aliased */
    for (size_t i = 0; i < n; i++)
        r->limb[i] = t[i];
    r->n = n;
    bn_norm(r);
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

/* r = a << k. Bits shifted past BN_MAX_LIMBS limbs are dropped. */
void bn_shl(bn_t *r, const bn_t *a, size_t k)
{
    bn_t t;
    size_t ls = k / 32;
    unsigned bs = (unsigned)(k % 32);
    if (a->n == 0 || ls >= BN_MAX_LIMBS) {
        bn_zero(r);
        return;
    }
    size_t n = a->n + ls + 1;
    if (n > BN_MAX_LIMBS)
        n = BN_MAX_LIMBS;
    for (size_t i = 0; i < n; i++) {
        /* t[i] takes bits from a[i-ls] and a[i-ls-1] */
        uint32_t v = 0;
        if (i >= ls) {
            size_t j = i - ls;
            if (j < a->n)
                v = a->limb[j] << bs;
            if (bs && j >= 1 && j - 1 < a->n)
                v |= a->limb[j - 1] >> (32 - bs);
        }
        t.limb[i] = v;
    }
    t.n = n;
    bn_norm(&t);
    bn_copy(r, &t);
}

/* r = a >> k (floor division by 2^k). */
void bn_shr(bn_t *r, const bn_t *a, size_t k)
{
    bn_t t;
    size_t ls = k / 32;
    unsigned bs = (unsigned)(k % 32);
    if (ls >= a->n) {
        bn_zero(r);
        return;
    }
    size_t n = a->n - ls;
    for (size_t i = 0; i < n; i++) {
        uint32_t v = a->limb[i + ls] >> bs;
        if (bs && i + ls + 1 < a->n)
            v |= a->limb[i + ls + 1] << (32 - bs);
        t.limb[i] = v;
    }
    t.n = n;
    bn_norm(&t);
    bn_copy(r, &t);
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

