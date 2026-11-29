/* montgomery.c — OWNER: Yashas G S
 *
 * Montgomery arithmetic and the constant-time Montgomery-ladder modular
 * exponentiation used as the countermeasure to the timing attack on
 * bn_modexp().
 *
 * Notation: m odd, s = ctx->nlimbs = m->n, R = 2^(32*s).
 * Montgomery form of x is xR mod m; mont_mul(aR, bR) = abR mod m.
 *
 * Constant-time scope: the core multiply (mont_mul_raw) and the ladder run
 * a fixed sequence of operations and memory accesses for a given modulus
 * size; the final conditional subtraction and the ladder swap are done
 * with masks, not branches. Conversion into Montgomery form reduces the
 * (public) base with the variable-time bn_mod, and the final bn_t outputs
 * are normalised, which leaks only the length of the result.
 */
#include "bignum.h"
#include "bn_internal.h"

/* Fixed-length limb vectors used internally, s <= BN_MAX_LIMBS. */

/* CIOS — Coarsely Integrated Operand Scanning (Koc, Acar, Kaliski 1996).
 * Sets t[0..s] = (a*b + q*m) / R for the unique q < R that makes the sum
 * divisible by R. For a, b < m this is < 2m, so it is either the result
 * or the result + m. t must have room for s + 2 limbs. */
static void cios_core(uint32_t *t, const uint32_t *a, const uint32_t *b,
                      const uint32_t *m, size_t s, uint32_t minv)
{
    for (size_t i = 0; i < s + 2; i++)
        t[i] = 0;

    for (size_t i = 0; i < s; i++) {
        /* t += a * b[i] */
        uint64_t c = 0;
        uint64_t bi = b[i];
        for (size_t j = 0; j < s; j++) {
            uint64_t x = (uint64_t)t[j] + (uint64_t)a[j] * bi + c;
            t[j] = (uint32_t)x;
            c = x >> 32;
        }
        uint64_t x = (uint64_t)t[s] + c;
        t[s] = (uint32_t)x;
        t[s + 1] = (uint32_t)(x >> 32);

        /* choose q so that t + q*m is divisible by 2^32, then shift */
        uint32_t q = t[0] * minv;
        uint64_t qq = q;
        x = (uint64_t)t[0] + qq * m[0];
        c = x >> 32; /* low word is 0 by construction */
        for (size_t j = 1; j < s; j++) {
            x = (uint64_t)t[j] + qq * m[j] + c;
            t[j - 1] = (uint32_t)x;
            c = x >> 32;
        }
        x = (uint64_t)t[s] + c;
        t[s - 1] = (uint32_t)x;
        t[s] = t[s + 1] + (uint32_t)(x >> 32);
    }
}

/* out = a * b * R^-1 mod m for a, b < m (each s limbs, zero-padded),
 * constant-time: the final subtraction is masked, not branched.
 * out may alias a or b. */
static void mont_mul_raw(uint32_t *out, const uint32_t *a, const uint32_t *b,
                         const uint32_t *m, size_t s, uint32_t minv)
{
    uint32_t t[BN_MAX_LIMBS + 2];
    cios_core(t, a, b, m, s, minv);

    /* Final conditional subtraction, branch-free:
     * u = t - m over s+1 limbs; keep u iff no borrow (t >= m). */
    uint32_t u[BN_MAX_LIMBS];
    uint64_t borrow = 0;
    for (size_t j = 0; j < s; j++) {
        uint64_t d = (uint64_t)t[j] - m[j] - borrow;
        u[j] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
    uint64_t d = (uint64_t)t[s] - borrow;
    borrow = (d >> 32) & 1u;                    /* 1 iff t < m */
    uint32_t keep_u = (uint32_t)0 - (uint32_t)(1u - borrow);
    for (size_t j = 0; j < s; j++)
        out[j] = (u[j] & keep_u) | (t[j] & ~keep_u);
}

/* Same product, but with the textbook data-dependent final step:
 *     if (t >= m) t -= m;      <- the "extra reduction"
 * INTENTIONALLY LEAKY: the branch (and the extra subtraction it guards)
 * makes the running time depend on the operands. Used only by the
 * deliberately vulnerable bn_modexp(); see bn_internal.h. Returns 1 if the
 * extra reduction was performed. out may alias a or b. */
int bn_mont_mul_leaky_raw(uint32_t *out, const uint32_t *a, const uint32_t *b,
                          const uint32_t *m, size_t s, uint32_t minv)
{
    uint32_t t[BN_MAX_LIMBS + 2];
    cios_core(t, a, b, m, s, minv);

    int ge = t[s] != 0;
    if (!ge) {
        ge = 1; /* equal counts as >= */
        for (size_t j = s; j-- > 0;) {
            if (t[j] != m[j]) {
                ge = t[j] > m[j];
                break;
            }
        }
    }
    if (ge) {
        uint64_t borrow = 0;
        for (size_t j = 0; j < s; j++) {
            uint64_t d = (uint64_t)t[j] - m[j] - borrow;
            t[j] = (uint32_t)d;
            borrow = (d >> 32) & 1u;
        }
    }
    for (size_t j = 0; j < s; j++)
        out[j] = t[j];
    return ge;
}

/* Copy a (which must be < m, hence at most s limbs) into a zero-padded
 * s-limb vector. */
static void load_padded(uint32_t *dst, const bn_t *a, size_t s)
{
    for (size_t i = 0; i < s; i++)
        dst[i] = i < a->n ? a->limb[i] : 0;
}

static void store_norm(bn_t *r, const uint32_t *src, size_t s)
{
    for (size_t i = 0; i < s; i++)
        r->limb[i] = src[i];
    r->n = s;
    while (r->n > 0 && r->limb[r->n - 1] == 0)
        r->n--;
}

/* Branch-free conditional swap of two s-limb vectors: mask is all-ones to
 * swap, zero to leave them alone. */
static void cswap(uint32_t *x, uint32_t *y, size_t s, uint32_t mask)
{
    for (size_t i = 0; i < s; i++) {
        uint32_t t = (x[i] ^ y[i]) & mask;
        x[i] ^= t;
        y[i] ^= t;
    }
}

/* Set up a Montgomery context for odd m. Returns -1 if m is even, zero, or
 * uses all BN_MAX_LIMBS limbs (computing R^2 mod m needs one limb of
 * headroom).
 *   minv = -m^-1 mod 2^32 by Newton iteration x <- x*(2 - m0*x) on the low
 *          limb: x0 = m0 is correct to 3 bits (m0^2 = 1 mod 8) and each
 *          step doubles the precision, so 4 steps give >= 32 bits.
 *   r2   = R^2 mod m: 2^(64*s) mod m directly when it fits in a bn_t,
 *          otherwise R mod m followed by 32*s modular doublings. */
int bn_mont_init(bn_mont_ctx *ctx, const bn_t *m)
{
    if (!bn_is_odd(m) || m->n >= BN_MAX_LIMBS)
        return -1;

    bn_mont_ctx c;
    bn_copy(&c.m, m);
    c.nlimbs = m->n;

    uint32_t m0 = m->limb[0];
    uint32_t x = m0;
    for (int i = 0; i < 4; i++)
        x *= 2u - m0 * x;
    c.minv = (uint32_t)0 - x;

    bn_t t;
    bn_from_u64(&t, 1);
    if (2 * c.nlimbs < BN_MAX_LIMBS) {
        /* R^2 = 2^(64*s) has 2s+1 limbs and fits: reduce it directly */
        bn_shl(&t, &t, 64 * c.nlimbs);
        bn_mod(&t, &t, m);
    } else {
        /* R mod m (s+1 limbs fits since s < BN_MAX_LIMBS), then
         * R^2 mod m = R * 2^(32*s) mod m by 32*s modular doublings */
        bn_shl(&t, &t, 32 * c.nlimbs);
        bn_mod(&t, &t, m);
        for (size_t i = 0; i < 32 * c.nlimbs; i++) {
            bn_add(&t, &t, &t); /* t < m, so 2t fits in s+1 limbs */
            if (bn_cmp(&t, m) >= 0)
                bn_sub(&t, &t, m);
        }
    }
    bn_copy(&c.r2, &t);

    *ctx = c;
    return 0;
}

/* r = a * b * R^-1 mod m. a and b must be < m (i.e. in Montgomery form);
 * an out-of-range input is first reduced mod m as a safety net. */
void bn_mont_mul(bn_t *r, const bn_t *a, const bn_t *b, const bn_mont_ctx *ctx)
{
    size_t s = ctx->nlimbs;
    uint32_t av[BN_MAX_LIMBS] = {0}, bv[BN_MAX_LIMBS] = {0};
    bn_t tmp;

    if (bn_cmp(a, &ctx->m) >= 0) {
        bn_mod(&tmp, a, &ctx->m);
        load_padded(av, &tmp, s);
    } else {
        load_padded(av, a, s);
    }
    if (bn_cmp(b, &ctx->m) >= 0) {
        bn_mod(&tmp, b, &ctx->m);
        load_padded(bv, &tmp, s);
    } else {
        load_padded(bv, b, s);
    }

    mont_mul_raw(av, av, bv, ctx->m.limb, s, ctx->minv);
    store_norm(r, av, s);
}

/* r = base^exp mod m, Montgomery ladder over exactly exp_bits bits
 * (bits of exp above exp_bits are ignored; pass the modulus bit length
 * so the loop count does not depend on the exponent's own length).
 *
 * Invariant: x1 = x0 * base. Each iteration does exactly one Montgomery
 * multiply and one Montgomery square whatever the bit is; the bit only
 * drives a masked swap (mask = 0 - bit), never a branch:
 *   swap(x0, x1) if bit;  x1 = x0*x1;  x0 = x0^2;  swap(x0, x1) if bit
 * which is  bit=0: (x0^2, x0*x1)   bit=1: (x0*x1, x1^2). */
void bn_modexp_ladder(bn_t *r, const bn_t *base, const bn_t *exp, size_t exp_bits,
                      const bn_mont_ctx *ctx)
{
    size_t s = ctx->nlimbs;
    const uint32_t *m = ctx->m.limb;
    uint32_t x0[BN_MAX_LIMBS] = {0}, x1[BN_MAX_LIMBS] = {0};
    uint32_t r2[BN_MAX_LIMBS] = {0}, one[BN_MAX_LIMBS] = {0};
    bn_t b;

    for (size_t i = 0; i < s; i++)
        one[i] = 0;
    one[0] = 1;
    load_padded(r2, &ctx->r2, s);

    /* into Montgomery form */
    bn_mod(&b, base, &ctx->m);
    load_padded(x1, &b, s);
    mont_mul_raw(x1, x1, r2, m, s, ctx->minv);  /* base * R mod m */
    mont_mul_raw(x0, one, r2, m, s, ctx->minv); /* 1 * R mod m    */

    for (size_t i = exp_bits; i-- > 0;) {
        uint32_t bit = (uint32_t)bn_test_bit(exp, i);
        uint32_t mask = (uint32_t)0 - bit;
        cswap(x0, x1, s, mask);
        mont_mul_raw(x1, x0, x1, m, s, ctx->minv);
        mont_mul_raw(x0, x0, x0, m, s, ctx->minv);
        cswap(x0, x1, s, mask);
    }

    /* out of Montgomery form */
    mont_mul_raw(x0, x0, one, m, s, ctx->minv);
    store_norm(r, x0, s);
}
