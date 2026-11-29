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
#include "bn_internal.h"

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

/* q = a / b, r = a % b (q or r may be NULL). Returns -1 if b == 0.
 *
 * Knuth, TAOCP Vol. 2, 4.3.1, Algorithm D, with base 2^32:
 *   D1 normalise: shift so the divisor's top limb has its high bit set;
 *      the dividend gains one extra limb.
 *   D3 estimate q-hat = (u[j+n]*B + u[j+n-1]) / v[n-1] and correct it with
 *      the second divisor limb; after this q-hat is at most 1 too large.
 *   D4 multiply-and-subtract q-hat * v from u[j..j+n].
 *   D6 if that went negative, decrement q-hat and add v back once.
 *   D8 un-normalise the remainder.
 * A single-limb divisor takes a simple short-division fast path. */
int bn_divmod(bn_t *q, bn_t *r, const bn_t *a, const bn_t *b)
{
    if (b->n == 0)
        return -1;

    bn_t qt, rt;

    if (bn_cmp(a, b) < 0) {
        bn_copy(&rt, a);
        bn_zero(&qt);
    } else if (b->n == 1) {
        /* short division */
        uint64_t d = b->limb[0], rem = 0;
        for (size_t i = a->n; i-- > 0;) {
            uint64_t cur = (rem << 32) | a->limb[i];
            qt.limb[i] = (uint32_t)(cur / d);
            rem = cur % d;
        }
        qt.n = a->n;
        bn_norm(&qt);
        bn_from_u64(&rt, rem);
    } else {
        size_t n = b->n, m = a->n - b->n;
        uint32_t u[BN_MAX_LIMBS + 1], v[BN_MAX_LIMBS];

        /* D1: normalise */
        unsigned s = 32 - limb_bits(b->limb[n - 1]);
        if (s) {
            for (size_t i = n - 1; i > 0; i--)
                v[i] = (b->limb[i] << s) | (b->limb[i - 1] >> (32 - s));
            v[0] = b->limb[0] << s;
            u[a->n] = a->limb[a->n - 1] >> (32 - s);
            for (size_t i = a->n - 1; i > 0; i--)
                u[i] = (a->limb[i] << s) | (a->limb[i - 1] >> (32 - s));
            u[0] = a->limb[0] << s;
        } else {
            for (size_t i = 0; i < n; i++)
                v[i] = b->limb[i];
            for (size_t i = 0; i < a->n; i++)
                u[i] = a->limb[i];
            u[a->n] = 0;
        }

        const uint64_t B = (uint64_t)1 << 32;
        for (size_t j = m + 1; j-- > 0;) {
            /* D3: estimate q-hat from the top two limbs */
            uint64_t num = ((uint64_t)u[j + n] << 32) | u[j + n - 1];
            uint64_t qhat = num / v[n - 1];
            uint64_t rhat = num % v[n - 1];
            /* at most two corrections (Knuth's Theorem B) */
            while (qhat >= B ||
                   qhat * v[n - 2] > ((rhat << 32) | u[j + n - 2])) {
                qhat--;
                rhat += v[n - 1];
                if (rhat >= B)
                    break;
            }

            /* D4: u[j..j+n] -= qhat * v */
            uint64_t carry = 0, borrow = 0;
            for (size_t i = 0; i < n; i++) {
                uint64_t p = qhat * v[i] + carry;
                carry = p >> 32;
                uint64_t t = (uint64_t)u[i + j] - (uint32_t)p - borrow;
                u[i + j] = (uint32_t)t;
                borrow = (t >> 32) & 1u;
            }
            uint64_t t = (uint64_t)u[j + n] - carry - borrow;
            u[j + n] = (uint32_t)t;
            borrow = (t >> 32) & 1u;

            /* D5/D6: went negative -> q-hat was one too large, add back */
            if (borrow) {
                qhat--;
                uint64_t c = 0;
                for (size_t i = 0; i < n; i++) {
                    uint64_t sum = (uint64_t)u[i + j] + v[i] + c;
                    u[i + j] = (uint32_t)sum;
                    c = sum >> 32;
                }
                u[j + n] = (uint32_t)((uint64_t)u[j + n] + c); /* carry cancels the borrow */
            }
            qt.limb[j] = (uint32_t)qhat;
        }
        qt.n = m + 1;
        bn_norm(&qt);

        /* D8: remainder = u[0..n-1] >> s */
        for (size_t i = 0; i < n; i++) {
            uint32_t w = u[i] >> s;
            if (s)
                w |= u[i + 1] << (32 - s);
            rt.limb[i] = w;
        }
        rt.n = n;
        bn_norm(&rt);
    }

    if (q)
        bn_copy(q, &qt);
    if (r)
        bn_copy(r, &rt);
    return 0;
}

/* r = a mod m. Returns -1 if m == 0. */
int bn_mod(bn_t *r, const bn_t *a, const bn_t *m)
{
    return bn_divmod(NULL, r, a, m);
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

/* g = gcd(a, b) by Euclid's algorithm. gcd(0, 0) = 0. */
void bn_gcd(bn_t *g, const bn_t *a, const bn_t *b)
{
    bn_t x, y, t;
    bn_copy(&x, a);
    bn_copy(&y, b);
    while (!bn_is_zero(&y)) {
        bn_mod(&t, &x, &y);
        bn_copy(&x, &y);
        bn_copy(&y, &t);
    }
    bn_copy(g, &x);
}

/* Signed helper for bn_egcd: *res = old - q * cur, where old and cur are
 * sign/magnitude pairs (neg = 1 means negative). Zero is never negative. */
static void signed_sub_mul(bn_t *res, int *res_neg,
                           const bn_t *old, int old_neg,
                           const bn_t *q, const bn_t *cur, int cur_neg)
{
    bn_t p, t;
    int neg;
    bn_mul(&p, q, cur); /* |q * cur|, sign cur_neg */
    if (old_neg != cur_neg) {
        bn_add(&t, old, &p); /* opposite signs: magnitudes add */
        neg = old_neg;
    } else if (bn_cmp(old, &p) >= 0) {
        bn_sub(&t, old, &p);
        neg = old_neg;
    } else {
        bn_sub(&t, &p, old);
        neg = !old_neg;
    }
    if (bn_is_zero(&t))
        neg = 0;
    bn_copy(res, &t);
    *res_neg = neg;
}

/* Extended Euclid: g = gcd(a, b) = a*x + b*y, with signs returned in
 * *x_neg / *y_neg (1 = negative). Classic iterative form keeping
 * (r, s, t) with r = a*s + b*t as an invariant. |x| <= b/g and |y| <= a/g,
 * so all intermediates stay within the inputs' size. Any of x, x_neg, y,
 * y_neg may be NULL. */
void bn_egcd(bn_t *g, bn_t *x, int *x_neg, bn_t *y, int *y_neg, const bn_t *a, const bn_t *b)
{
    bn_t r0, r1, s0, s1, t0, t1, q, tmp;
    int s0n = 0, s1n = 0, t0n = 0, t1n = 0, tn;

    bn_copy(&r0, a);
    bn_copy(&r1, b);
    bn_from_u64(&s0, 1);
    bn_zero(&s1);
    bn_zero(&t0);
    bn_from_u64(&t1, 1);

    while (!bn_is_zero(&r1)) {
        bn_divmod(&q, &tmp, &r0, &r1);
        bn_copy(&r0, &r1);
        bn_copy(&r1, &tmp);

        signed_sub_mul(&tmp, &tn, &s0, s0n, &q, &s1, s1n);
        bn_copy(&s0, &s1);
        s0n = s1n;
        bn_copy(&s1, &tmp);
        s1n = tn;

        signed_sub_mul(&tmp, &tn, &t0, t0n, &q, &t1, t1n);
        bn_copy(&t0, &t1);
        t0n = t1n;
        bn_copy(&t1, &tmp);
        t1n = tn;
    }

    /* a and b are no longer needed; outputs may alias them */
    if (g) bn_copy(g, &r0);
    if (x) bn_copy(x, &s0);
    if (x_neg) *x_neg = s0n;
    if (y) bn_copy(y, &t0);
    if (y_neg) *y_neg = t0n;
}

/* r = a^-1 mod m, in [0, m). Returns -1 (r unchanged) if m == 0 or
 * gcd(a, m) != 1. */
int bn_modinv(bn_t *r, const bn_t *a, const bn_t *m)
{
    bn_t ar, g, x, one;
    int xn;
    if (bn_is_zero(m))
        return -1;
    bn_mod(&ar, a, m);
    bn_egcd(&g, &x, &xn, NULL, NULL, &ar, m);
    bn_from_u64(&one, 1);
    if (bn_cmp(&g, &one) != 0)
        return -1;
    bn_mod(&x, &x, m);
    if (xn && !bn_is_zero(&x))
        bn_sub(&x, m, &x);
    bn_copy(r, &x);
    return 0;
}

/* r = floor(sqrt(a)) by Newton's method x' = (x + a/x) / 2.
 * Start at x0 = 2^ceil(bits/2) >= sqrt(a). With floor division the sequence
 * strictly decreases while x > floor(sqrt(a)), so we stop at the first
 * step that fails to decrease. */
void bn_isqrt(bn_t *r, const bn_t *a)
{
    bn_t x, y, t;
    if (bn_is_zero(a)) {
        bn_zero(r);
        return;
    }
    bn_from_u64(&x, 1);
    bn_shl(&x, &x, (bn_bits(a) + 1) / 2);
    for (;;) {
        bn_divmod(&t, NULL, a, &x);
        bn_add(&y, &x, &t);
        bn_shr(&y, &y, 1);
        if (bn_cmp(&y, &x) >= 0)
            break;
        bn_copy(&x, &y);
    }
    bn_copy(r, &x);
}

/* r = floor(a^(1/k)), exact, by integer Newton iteration
 *   x' = ((k-1)*x + a / x^(k-1)) / k
 * from x0 = 2^ceil(bits/k) >= a^(1/k); stop when x stops decreasing.
 * x^(k-1) is built with an overflow guard: once it exceeds a, a / x^(k-1)
 * is 0 and the power need not be finished. k == 0 gives r = 0. */
void bn_iroot(bn_t *r, const bn_t *a, unsigned k)
{
    bn_t x, y, p, t, kk, km1;
    if (k == 0 || bn_is_zero(a)) {
        bn_zero(r);
        return;
    }
    if (k == 1) {
        bn_copy(r, a);
        return;
    }
    bn_from_u64(&kk, k);
    bn_from_u64(&km1, k - 1);
    bn_from_u64(&x, 1);
    bn_shl(&x, &x, (bn_bits(a) + k - 1) / k);
    for (;;) {
        /* p = x^(k-1), or "too big" (> a) */
        int big = 0;
        bn_from_u64(&p, 1);
        bn_divmod(&t, NULL, a, &x); /* t = floor(a / x) */
        for (unsigned i = 0; i + 1 < k; i++) {
            if (bn_cmp(&p, &t) > 0) { /* p*x > a */
                big = 1;
                break;
            }
            bn_mul(&p, &p, &x); /* <= a, so it fits */
        }
        if (big || bn_cmp(&p, a) > 0)
            bn_zero(&t);
        else
            bn_divmod(&t, NULL, a, &p);
        bn_mul(&y, &x, &km1);
        bn_add(&y, &y, &t);
        bn_divmod(&y, NULL, &y, &kk);
        if (bn_cmp(&y, &x) >= 0)
            break;
        bn_copy(&x, &y);
    }
    bn_copy(r, &x);
}

/* r = base^exp mod m.
 *
 * !!! INTENTIONALLY LEAKY — DO NOT USE FOR REAL KEYS !!!
 * Plain left-to-right square-and-multiply over Montgomery multiplication:
 *   - one square per exponent bit, plus a multiply ONLY when the bit is 1
 *     (time depends on the bit pattern / Hamming weight of exp), and
 *   - every Montgomery product ends with a BRANCHING "extra reduction"
 *     (if t >= m: t -= m), so the time of each operation depends on the
 *     operand values.
 * Together these are the classic leak exploited by Kocher (1996) and Dhem
 * et al. (1998); src/attacks/timing.c recovers exp bit by bit from it. The
 * countermeasure is bn_modexp_ladder() in montgomery.c.
 *
 * Odd m (every RSA modulus) up to BN_MAX_LIMBS-1 limbs uses the Montgomery
 * path. Even m falls back to bn_mul + bn_mod, which needs m to be at most
 * BN_MAX_LIMBS/2 = 68 limbs. m == 0 gives r = 0; m == 1 gives r = 0. */
void bn_modexp(bn_t *r, const bn_t *base, const bn_t *exp, const bn_t *m)
{
    bn_t acc, b;
    bn_mont_ctx ctx;

    if (bn_is_zero(m)) {
        bn_zero(r);
        return;
    }
    bn_mod(&b, base, m);

    if (bn_mont_init(&ctx, m) == 0) {
        size_t s = ctx.nlimbs;
        uint32_t x[BN_MAX_LIMBS] = {0}, a[BN_MAX_LIMBS] = {0};
        uint32_t r2[BN_MAX_LIMBS] = {0}, one[BN_MAX_LIMBS] = {0};
        for (size_t i = 0; i < b.n; i++)
            x[i] = b.limb[i];
        for (size_t i = 0; i < ctx.r2.n; i++)
            r2[i] = ctx.r2.limb[i];
        one[0] = 1;

        bn_mont_mul_leaky_raw(x, x, r2, m->limb, s, ctx.minv);   /* base*R mod m */
        bn_mont_mul_leaky_raw(a, one, r2, m->limb, s, ctx.minv); /* 1*R mod m    */
        for (size_t i = bn_bits(exp); i-- > 0;) {
            bn_mont_mul_leaky_raw(a, a, a, m->limb, s, ctx.minv);
            if (bn_test_bit(exp, i)) /* data-dependent branch: the leak */
                bn_mont_mul_leaky_raw(a, a, x, m->limb, s, ctx.minv);
        }
        bn_mont_mul_leaky_raw(a, a, one, m->limb, s, ctx.minv); /* out of Montgomery form */

        for (size_t i = 0; i < s; i++)
            acc.limb[i] = a[i];
        acc.n = s;
        bn_norm(&acc);
        bn_copy(r, &acc);
        return;
    }

    /* even modulus: plain multiply + Knuth D reduction */
    bn_from_u64(&acc, 1);
    bn_mod(&acc, &acc, m); /* 1 mod m (0 when m == 1) */
    for (size_t i = bn_bits(exp); i-- > 0;) {
        bn_mul(&acc, &acc, &acc);
        bn_mod(&acc, &acc, m);
        if (bn_test_bit(exp, i)) {
            bn_mul(&acc, &acc, &b);
            bn_mod(&acc, &acc, m);
        }
    }
    bn_copy(r, &acc);
}

/* Fill buf with len bytes from /dev/urandom. 0 ok, -1 on failure. */
static int read_urandom(uint8_t *buf, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return -1;
    setvbuf(f, NULL, _IONBF, 0); /* don't read-ahead more entropy than needed */
    size_t got = fread(buf, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

/* a = uniform random integer below 2^bits, from /dev/urandom.
 * set_top forces bit bits-1 (so bn_bits(a) == bits); set_odd forces bit 0.
 * Returns -1 (a unchanged) if bits > 32*BN_MAX_LIMBS or the read fails.
 * bits == 0 gives a = 0. */
int bn_rand_bits(bn_t *a, size_t bits, int set_top, int set_odd)
{
    if (bits > (size_t)BN_MAX_LIMBS * 32)
        return -1;
    if (bits == 0) {
        bn_zero(a);
        return 0;
    }
    bn_t t;
    size_t nl = (bits + 31) / 32;
    uint8_t buf[BN_MAX_LIMBS * 4];
    if (read_urandom(buf, nl * 4) != 0)
        return -1;
    for (size_t i = 0; i < nl; i++)
        t.limb[i] = (uint32_t)buf[4 * i] | (uint32_t)buf[4 * i + 1] << 8 |
                    (uint32_t)buf[4 * i + 2] << 16 | (uint32_t)buf[4 * i + 3] << 24;
    for (size_t i = 0; i < nl * 4; i++)
        buf[i] = 0; /* don't leave key material on the stack */
    unsigned top = (unsigned)(bits % 32);
    if (top)
        t.limb[nl - 1] &= ((uint32_t)1 << top) - 1;
    if (set_top)
        t.limb[(bits - 1) / 32] |= (uint32_t)1 << ((bits - 1) % 32);
    if (set_odd)
        t.limb[0] |= 1u;
    t.n = nl;
    bn_norm(&t);
    bn_copy(a, &t);
    return 0;
}

/* a = uniform random integer with lo <= a < hi, by rejection sampling:
 * draw bn_bits(hi - lo) random bits until the draw is < hi - lo (expected
 * fewer than 2 draws). Returns -1 (a unchanged) if lo >= hi or on a
 * read failure. */
int bn_rand_range(bn_t *a, const bn_t *lo, const bn_t *hi)
{
    bn_t span, t;
    if (bn_cmp(lo, hi) >= 0)
        return -1;
    bn_sub(&span, hi, lo);
    size_t bits = bn_bits(&span);
    do {
        if (bn_rand_bits(&t, bits, 0, 0) != 0)
            return -1;
    } while (bn_cmp(&t, &span) >= 0);
    bn_add(&t, &t, lo);
    bn_copy(a, &t);
    return 0;
}

