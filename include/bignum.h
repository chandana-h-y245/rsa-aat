/* bignum.h — arbitrary-precision unsigned integers (no external libraries)
 * OWNER: Yashas G S
 * FROZEN INTERFACE: do not change signatures without telling the whole team.
 *
 * Representation: little-endian array of 32-bit limbs, fixed capacity.
 * Capacity covers 2 x 2048-bit products plus headroom (4352 bits).
 * All functions allow output to alias inputs unless noted.
 */
#ifndef BIGNUM_H
#define BIGNUM_H

#include <stdint.h>
#include <stddef.h>

#define BN_MAX_LIMBS 136

typedef struct {
    uint32_t limb[BN_MAX_LIMBS];
    size_t   n;              /* number of used limbs; 0 means value 0 */
} bn_t;

/* ---- construction / conversion ---- */
void   bn_zero(bn_t *a);
void   bn_from_u64(bn_t *a, uint64_t v);
int    bn_from_hex(bn_t *a, const char *hex);           /* 0 ok, -1 bad input   */
int    bn_to_hex(const bn_t *a, char *out, size_t cap); /* 0 ok, -1 buffer small */
void   bn_from_bytes(bn_t *a, const uint8_t *buf, size_t len); /* big-endian */
int    bn_to_bytes(const bn_t *a, uint8_t *buf, size_t len);   /* big-endian, left-padded */
void   bn_copy(bn_t *dst, const bn_t *src);

/* ---- inspection ---- */
int    bn_cmp(const bn_t *a, const bn_t *b);            /* -1, 0, 1 */
int    bn_is_zero(const bn_t *a);
int    bn_is_odd(const bn_t *a);
size_t bn_bits(const bn_t *a);
int    bn_test_bit(const bn_t *a, size_t i);
uint64_t bn_to_u64(const bn_t *a);                      /* low 64 bits */

/* ---- arithmetic ---- */
void   bn_add(bn_t *r, const bn_t *a, const bn_t *b);
int    bn_sub(bn_t *r, const bn_t *a, const bn_t *b);   /* requires a >= b; -1 otherwise */
void   bn_mul(bn_t *r, const bn_t *a, const bn_t *b);
int    bn_divmod(bn_t *q, bn_t *r, const bn_t *a, const bn_t *b); /* q or r may be NULL; -1 if b == 0 */
int    bn_mod(bn_t *r, const bn_t *a, const bn_t *m);
void   bn_shl(bn_t *r, const bn_t *a, size_t k);
void   bn_shr(bn_t *r, const bn_t *a, size_t k);

/* ---- number theory ---- */
void   bn_gcd(bn_t *g, const bn_t *a, const bn_t *b);
/* Extended Euclid: g = a*x + b*y. Signs returned separately (1 = negative). */
void   bn_egcd(bn_t *g, bn_t *x, int *x_neg, bn_t *y, int *y_neg,
               const bn_t *a, const bn_t *b);
int    bn_modinv(bn_t *r, const bn_t *a, const bn_t *m); /* 0 ok, -1 no inverse */
void   bn_isqrt(bn_t *r, const bn_t *a);                 /* floor(sqrt(a)) */
void   bn_iroot(bn_t *r, const bn_t *a, unsigned k);     /* floor(a^(1/k)) */

/* ---- modular exponentiation ---- */
/* Variable-time left-to-right square-and-multiply. INTENTIONALLY LEAKY (timing attack target). */
void   bn_modexp(bn_t *r, const bn_t *base, const bn_t *exp, const bn_t *m);

/* Montgomery arithmetic (m must be odd) */
typedef struct {
    bn_t     m;
    bn_t     r2;      /* R^2 mod m */
    uint32_t minv;    /* -m^-1 mod 2^32 */
    size_t   nlimbs;
} bn_mont_ctx;

int    bn_mont_init(bn_mont_ctx *ctx, const bn_t *m);
void   bn_mont_mul(bn_t *r, const bn_t *a, const bn_t *b, const bn_mont_ctx *ctx);
/* Constant-time Montgomery ladder over exp_bits bits (countermeasure). */
void   bn_modexp_ladder(bn_t *r, const bn_t *base, const bn_t *exp,
                        size_t exp_bits, const bn_mont_ctx *ctx);

/* ---- randomness (reads /dev/urandom) ---- */
int    bn_rand_bits(bn_t *a, size_t bits, int set_top, int set_odd);
int    bn_rand_range(bn_t *a, const bn_t *lo, const bn_t *hi); /* lo <= a < hi */

#endif
