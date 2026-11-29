/* protocol.c — OWNER: Kushal Kn
 *
 * Håstad broadcast attack (e = 3, same message, three moduli) and
 * common-modulus attack (same n, two ciphertexts, coprime exponents).
 *
 * Both follow the recipes in COMMUNICATION.md § "Next steps — Kushal".
 * Both return 1 on success, 0 on failure, -1 on bad input, and fill
 * stats->iterations and stats->seconds when stats is not NULL.
 */
#include "attacks.h"

#include <time.h>

/* ------------------------------------------------------------------ */
/* Håstad broadcast attack (e = 3)                                      */
/* ------------------------------------------------------------------ */

/* atk_hastad: given three ciphertexts c[0..2] = m^3 mod n[0..2] where
 * the moduli are pairwise coprime, recover m by CRT + integer cube root.
 *
 * CRT step: N = n0*n1*n2, Ni = N/ni, yi = Ni^-1 mod ni.
 *   x = (c0*y0*N0 + c1*y1*N1 + c2*y2*N2) mod N
 * Overflow guard: reduce ci*yi mod ni BEFORE multiplying by Ni, so the
 * largest intermediate is ~3×the modulus size (fits in BN_MAX_LIMBS for
 * ni up to ~1450 bits; demo uses 512-bit moduli).
 *
 * Returns 1 if bn_iroot(x,3)^3 == x (m recovered), 0 if not (padded),
 * -1 on bad input (non-coprime moduli or modinv failure). */
int atk_hastad(bn_t *m, const bn_t c[3], const bn_t n[3], atk_stats *stats)
{
    struct timespec t0, t1;
    timespec_get(&t0, TIME_UTC);

    if (!m || !c || !n)
        return -1;

    /* Check all three pairs of moduli are pairwise coprime. */
    bn_t one, g;
    bn_from_u64(&one, 1);
    bn_gcd(&g, &n[0], &n[1]);
    if (bn_cmp(&g, &one) != 0) return -1;
    bn_gcd(&g, &n[0], &n[2]);
    if (bn_cmp(&g, &one) != 0) return -1;
    bn_gcd(&g, &n[1], &n[2]);
    if (bn_cmp(&g, &one) != 0) return -1;

    /* N = n0 * n1 * n2 */
    bn_t N, N0, N1, N2;
    bn_mul(&N, &n[0], &n[1]);
    bn_mul(&N, &N, &n[2]);
    /* Ni = N / ni */
    bn_divmod(&N0, NULL, &N, &n[0]);
    bn_divmod(&N1, NULL, &N, &n[1]);
    bn_divmod(&N2, NULL, &N, &n[2]);

    /* yi = Ni^-1 mod ni */
    bn_t y0, y1, y2;
    if (bn_modinv(&y0, &N0, &n[0]) != 0) return -1;
    if (bn_modinv(&y1, &N1, &n[1]) != 0) return -1;
    if (bn_modinv(&y2, &N2, &n[2]) != 0) return -1;

    /* x = sum( ci * yi mod ni * Ni ) mod N
     * Reduce ci*yi mod ni first to keep intermediates small. */
    bn_t t, x;
    bn_zero(&x);

    bn_mul(&t, &c[0], &y0);  bn_mod(&t, &t, &n[0]);  bn_mul(&t, &t, &N0);
    bn_add(&x, &x, &t);
    bn_mul(&t, &c[1], &y1);  bn_mod(&t, &t, &n[1]);  bn_mul(&t, &t, &N1);
    bn_add(&x, &x, &t);
    bn_mul(&t, &c[2], &y2);  bn_mod(&t, &t, &n[2]);  bn_mul(&t, &t, &N2);
    bn_add(&x, &x, &t);

    bn_mod(&x, &x, &N);

    /* m_candidate = floor(x^(1/3)); success iff candidate^3 == x */
    bn_t cand, check;
    bn_iroot(&cand, &x, 3);
    bn_mul(&check, &cand, &cand);
    bn_mul(&check, &check, &cand);

    timespec_get(&t1, TIME_UTC);

    if (stats) {
        stats->iterations = 1;
        stats->seconds = (double)(t1.tv_sec  - t0.tv_sec) +
                         (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
    }

    if (bn_cmp(&check, &x) != 0)
        return 0;   /* cube root not exact — padded or wrong inputs */

    bn_copy(m, &cand);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Common-modulus attack                                                */
/* ------------------------------------------------------------------ */

/* atk_common_modulus: given c1 = m^e1 mod n and c2 = m^e2 mod n with
 * gcd(e1, e2) == 1, recover m = c1^a * c2^b mod n where a*e1 + b*e2 = 1
 * (Bézout).  A negative coefficient means using the modular inverse:
 *   if a < 0: use c1^-1 mod n raised to |a| (and same for b).
 *
 * Returns 1 on success (m recovered), 0 if gcd(e1,e2) != 1,
 * -1 on bad input or if any modular inverse does not exist. */
int atk_common_modulus(bn_t *m, const bn_t *c1, const bn_t *c2,
                       const bn_t *n, const bn_t *e1, const bn_t *e2,
                       atk_stats *stats)
{
    struct timespec t0, t1;
    timespec_get(&t0, TIME_UTC);

    if (!m || !c1 || !c2 || !n || !e1 || !e2)
        return -1;
    if (bn_is_zero(n) || bn_is_zero(e1) || bn_is_zero(e2))
        return -1;

    /* Extended GCD: g = a*e1 + b*e2, with sign flags a_neg, b_neg. */
    bn_t g, a, b;
    int  a_neg, b_neg;
    bn_egcd(&g, &a, &a_neg, &b, &b_neg, e1, e2);

    bn_t one;
    bn_from_u64(&one, 1);
    if (bn_cmp(&g, &one) != 0) {
        if (stats) { stats->iterations = 0; stats->seconds = 0.0; }
        return 0;   /* gcd != 1; attack doesn't apply */
    }

    /* Base for c1: use c1 or c1^-1 depending on sign of a. */
    bn_t base1, base2, ra, rb;

    if (a_neg) {
        if (bn_modinv(&base1, c1, n) != 0) return -1;
    } else {
        bn_copy(&base1, c1);
    }

    if (b_neg) {
        if (bn_modinv(&base2, c2, n) != 0) return -1;
    } else {
        bn_copy(&base2, c2);
    }

    /* m = base1^|a| * base2^|b| mod n */
    bn_modexp(&ra, &base1, &a, n);
    bn_modexp(&rb, &base2, &b, n);
    bn_mul(&ra, &ra, &rb);
    bn_mod(m, &ra, n);

    timespec_get(&t1, TIME_UTC);

    if (stats) {
        stats->iterations = 1;
        stats->seconds = (double)(t1.tv_sec  - t0.tv_sec) +
                         (double)(t1.tv_nsec - t0.tv_nsec) * 1e-9;
    }

    return 1;
}
