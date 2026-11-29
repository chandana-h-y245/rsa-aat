/* factoring.c — OWNER: Chandana H Y
 *
 * Factoring attacks on badly chosen RSA primes:
 *   - Fermat's method, which is fast when |p - q| is small;
 *   - Pollard's p - 1 method, which is fast when p - 1 is B-smooth.
 * Both return 1 on success, 0 on failure, -1 on error, and fill `stats`
 * (may be NULL) as described in attacks.h.
 */
#include "attacks.h"

#include <stdlib.h>
#include <time.h>

static double now_seconds(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void fill_stats(atk_stats *stats, uint64_t iterations, double t_start)
{
    if (stats) {
        stats->iterations = iterations;
        stats->seconds = now_seconds() - t_start;
    }
}

/* n mod d for a small d (short division). */
static uint32_t mod_small(const bn_t *n, uint32_t d)
{
    uint64_t r = 0;
    for (size_t i = n->n; i-- > 0;)
        r = ((r << 32) | n->limb[i]) % d;
    return (uint32_t)r;
}

/* ------------------------------------------------------------------ */
/* Fermat                                                               */
/* ------------------------------------------------------------------ */

/* Quadratic-residue filters: a perfect square is a square modulo every m.
 * Checking mod 64, 63, 65 and 11 rejects about 99% of non-squares before
 * the (much more expensive) integer square root. */
static const uint32_t qr_mod[4] = {64, 63, 65, 11};
static unsigned char qr_table[4][65];

static void init_qr_tables(void)
{
    static int done;
    if (done)
        return;
    for (int k = 0; k < 4; k++)
        for (uint32_t i = 0; i < qr_mod[k]; i++)
            qr_table[k][(i * i) % qr_mod[k]] = 1;
    done = 1;
}

/* 1 if x is a perfect square (root in *root), else 0. */
static int is_square(const bn_t *x, bn_t *root)
{
    bn_t r2;
    for (int k = 0; k < 4; k++)
        if (!qr_table[k][mod_small(x, qr_mod[k])])
            return 0;
    bn_isqrt(root, x);
    bn_mul(&r2, root, root);
    return bn_cmp(&r2, x) == 0;
}

/* Fermat's factorisation: N = a^2 - b^2 = (a + b)(a - b).
 * Start at a = ceil(sqrt(N)) and step a by 1 until a^2 - N is a perfect
 * square b^2. If p and q are close, a = (p + q)/2 is reached after about
 * (p - q)^2 / (8 sqrt(N)) steps, so a tiny gap factors at once.
 * a^2 - N is updated incrementally: (a+1)^2 - N = (a^2 - N) + 2a + 1.
 *
 * On success (returns 1) p >= q are the two factors, both > 1.
 * Returns 0 if no factor was found within max_iter steps (or N is an odd
 * prime, where the only representation is the trivial one), and -1 if
 * N < 3. An even N gives p = N/2, q = 2 directly. stats->iterations is
 * the number of values of a tried. */
int atk_fermat(bn_t *p, bn_t *q, const bn_t *n, uint64_t max_iter, atk_stats *stats)
{
    double t_start = now_seconds();
    bn_t a, b2, b, one, step, three;

    if (!p || !q || !n)
        return -1;
    bn_from_u64(&three, 3);
    if (bn_cmp(n, &three) < 0) {
        fill_stats(stats, 0, t_start);
        return -1;
    }
    bn_from_u64(&one, 1);
    if (!bn_is_odd(n)) {
        bn_t two, half;
        bn_from_u64(&two, 2);
        bn_shr(&half, n, 1);
        bn_copy(p, &half);
        bn_copy(q, &two);
        fill_stats(stats, 0, t_start);
        return 1;
    }
    init_qr_tables();

    /* a = ceil(sqrt(N)), b2 = a^2 - N */
    bn_isqrt(&a, n);
    bn_mul(&b2, &a, &a);
    if (bn_cmp(&b2, n) < 0) {
        bn_add(&a, &a, &one);
        bn_mul(&b2, &a, &a);
    }
    bn_sub(&b2, &b2, n);

    uint64_t it;
    for (it = 0; it < max_iter; it++) {
        if (is_square(&b2, &b)) {
            bn_t f1, f2;
            bn_add(&f1, &a, &b);
            bn_sub(&f2, &a, &b);
            fill_stats(stats, it + 1, t_start);
            if (bn_cmp(&f2, &one) == 0)
                return 0; /* only the trivial N = N * 1: N is prime */
            bn_copy(p, &f1);
            bn_copy(q, &f2);
            return 1;
        }
        /* b2 += 2a + 1; a += 1 */
        bn_add(&step, &a, &a);
        bn_add(&step, &step, &one);
        bn_add(&b2, &b2, &step);
        bn_add(&a, &a, &one);
    }
    fill_stats(stats, it, t_start);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Pollard p - 1                                                        */
/* ------------------------------------------------------------------ */

int atk_pollard_pm1(bn_t *p, const bn_t *n, uint32_t bound, atk_stats *stats)
{
    (void)p;
    (void)n;
    (void)bound;
    (void)stats;
    return -1; /* TODO: not implemented */
}
