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

#define PM1_MAX_BOUND (1u << 24) /* sieve memory: one byte per integer */
#define PM1_BATCH 128            /* prime powers between gcd checks     */

/* g = gcd(a - 1, n); classify: 1 = proper factor, 0 = trivial (1),
 * 2 = everything (n). */
static int pm1_check(bn_t *g, const bn_t *a, const bn_t *n)
{
    bn_t one, am1;
    bn_from_u64(&one, 1);
    if (bn_is_zero(a))
        bn_sub(&am1, n, &one); /* a = 0 can only happen if gcd(base, n) > 1 */
    else
        bn_sub(&am1, a, &one);
    bn_gcd(g, &am1, n);
    if (bn_cmp(g, &one) == 0)
        return 0;
    return bn_cmp(g, n) == 0 ? 2 : 1;
}

/* Pollard's p - 1 (stage 1). For a prime p | N, if p - 1 divides
 *   M = prod over primes l <= B of l^floor(log_l B)
 * then a^M = 1 (mod p) by Fermat's little theorem, so gcd(a^M - 1, N) is
 * divisible by p. a^M is built one prime power at a time, with a gcd
 * check every PM1_BATCH prime powers. If a check returns N itself (q - 1
 * also became fully covered in the same batch), the batch is replayed from
 * the last checkpoint one prime at a time, then one factor l at a time;
 * if even that hits N, the next base (2, 3, 5, 7, 11) is tried.
 *
 * On success (returns 1) *p is a nontrivial factor of N (not necessarily
 * the smaller one). Returns 0 if no factor was found with this bound,
 * -1 if N < 4, bound < 2, bound > 2^24, or memory runs out. An even N
 * gives *p = 2. stats->iterations counts modular exponentiations by a
 * prime power (including replays). */
int atk_pollard_pm1(bn_t *p, const bn_t *n, uint32_t bound, atk_stats *stats)
{
    double t_start = now_seconds();
    uint64_t iters = 0;
    int ret = -1;
    unsigned char *comp = NULL;
    uint32_t *primes = NULL;
    size_t np = 0;
    bn_t four, g;

    if (!p || !n)
        return -1;
    bn_from_u64(&four, 4);
    if (bn_cmp(n, &four) < 0 || bound < 2 || bound > PM1_MAX_BOUND)
        goto out;
    if (!bn_is_odd(n)) {
        bn_from_u64(p, 2);
        ret = 1;
        goto out;
    }

    /* primes <= bound */
    comp = calloc((size_t)bound + 1, 1);
    if (!comp)
        goto out;
    for (uint64_t i = 2; i <= bound; i++)
        if (!comp[i]) {
            np++;
            for (uint64_t j = i * i; j <= bound; j += i)
                comp[j] = 1;
        }
    primes = malloc(np * sizeof *primes);
    if (!primes)
        goto out;
    np = 0;
    for (uint32_t i = 2; i <= bound && i != 0; i++)
        if (!comp[i])
            primes[np++] = i;

    static const uint32_t bases[] = {2, 3, 5, 7, 11};
    ret = 0;
    for (size_t bi = 0; bi < sizeof bases / sizeof bases[0]; bi++) {
        bn_t a, saved, e;
        bn_from_u64(&a, bases[bi]);
        bn_mod(&a, &a, n);
        /* the base itself may share a factor with n */
        bn_gcd(&g, &a, n);
        if (!bn_is_zero(&a) && bn_cmp(&g, n) != 0 && !(g.n == 1 && g.limb[0] == 1)) {
            bn_copy(p, &g);
            ret = 1;
            goto out;
        }
        bn_copy(&saved, &a);
        size_t saved_i = 0;
        int hit_n = 0;

        for (size_t i = 0; i < np; i++) {
            uint64_t pk = primes[i];
            while (pk * primes[i] <= bound)
                pk *= primes[i];
            bn_from_u64(&e, pk);
            bn_modexp(&a, &a, &e, n);
            iters++;

            if ((i + 1) % PM1_BATCH != 0 && i + 1 != np)
                continue;
            int c = pm1_check(&g, &a, n);
            if (c == 1) {
                bn_copy(p, &g);
                ret = 1;
                goto out;
            }
            if (c == 0) {
                bn_copy(&saved, &a);
                saved_i = i + 1;
                continue;
            }

            /* c == 2: replay the batch from the checkpoint, finely */
            bn_copy(&a, &saved);
            for (size_t k = saved_i; k <= i; k++) {
                bn_from_u64(&e, primes[k]);
                uint64_t pw = primes[k];
                for (;;) { /* l, l^2, ... up to the prime power used above */
                    bn_modexp(&a, &a, &e, n);
                    iters++;
                    c = pm1_check(&g, &a, n);
                    if (c == 1) {
                        bn_copy(p, &g);
                        ret = 1;
                        goto out;
                    }
                    if (c == 2 || pw * primes[k] > bound)
                        break;
                    pw *= primes[k];
                }
                if (c == 2)
                    break;
            }
            hit_n = 1; /* p-1 and q-1 covered by the same prime power */
            break;
        }
        if (!hit_n)
            break; /* the whole bound gave gcd 1: a new base will not help */
    }

out:
    fill_stats(stats, iters, t_start);
    free(comp);
    free(primes);
    return ret;
}

/* ------------------------------------------------------------------ */
/* Pollard's rho (Brent's variant) — direct factoring of small keys     */
/* ------------------------------------------------------------------ */

#define RHO_BATCH 128   /* differences multiplied together per gcd */
#define RHO_MAX_C 32    /* polynomial constants tried before giving up */

/* r = (a + b) mod n for a, b < n */
static void add_mod(bn_t *r, const bn_t *a, const bn_t *b, const bn_t *n)
{
    bn_add(r, a, b);
    if (bn_cmp(r, n) >= 0)
        bn_sub(r, r, n);
}

/* r = |a - b| */
static void abs_diff(bn_t *r, const bn_t *a, const bn_t *b)
{
    if (bn_cmp(a, b) >= 0)
        bn_sub(r, a, b);
    else
        bn_sub(r, b, a);
}

/* One step of the pseudo-random walk, in Montgomery form:
 * y <- y*y*R^-1 + c (mod n). This is still a polynomial map mod every
 * prime p | n, which is all rho needs, and costs one Montgomery multiply. */
static void rho_step(bn_t *y, const bn_t *c, const bn_mont_ctx *ctx)
{
    bn_mont_mul(y, y, y, ctx);
    add_mod(y, y, c, &ctx->m);
}

/* Pollard's rho with Brent's cycle detection (R. P. Brent, "An improved
 * Monte Carlo factorization algorithm", BIT 20, 1980). The walk y_{i+1} =
 * f(y_i) mod p enters a cycle after about sqrt(p) steps; gcd(|x - y|, n)
 * then reveals p. Differences are multiplied together and one gcd is taken
 * per RHO_BATCH steps; if that gcd is n, the batch is replayed one step at
 * a time; if even that gives n, the next constant c (1, 2, 3, ...) is tried.
 *
 * Cost is about sqrt(p) steps for the smaller prime p: instant for 64-bit
 * moduli, seconds to minutes around 90-100 bits, and hopeless for real key
 * sizes (each extra 2 bits of p doubles the work).
 *
 * Returns 1 with a nontrivial factor in *p, 0 if n is (probably) prime or
 * nothing was found within max_iter steps, -1 if n < 4. An even n gives
 * *p = 2. stats->iterations counts polynomial steps (including replays). */
int atk_pollard_rho(bn_t *p, const bn_t *n, uint64_t max_iter, atk_stats *stats)
{
    double t_start = now_seconds();
    uint64_t steps = 0;
    bn_t four, one, g;

    if (!p || !n)
        return -1;
    bn_from_u64(&four, 4);
    if (bn_cmp(n, &four) < 0) {
        fill_stats(stats, 0, t_start);
        return -1;
    }
    if (!bn_is_odd(n)) {
        bn_from_u64(p, 2);
        fill_stats(stats, 0, t_start);
        return 1;
    }
    int pr = rsa_is_probable_prime(n, 0);
    if (pr != 0) {
        fill_stats(stats, 0, t_start);
        return pr < 0 ? -1 : 0; /* a prime has no factor to find */
    }

    bn_mont_ctx ctx;
    if (bn_mont_init(&ctx, n) != 0) {
        fill_stats(stats, 0, t_start);
        return -1;
    }
    bn_from_u64(&one, 1);

    for (uint64_t cv = 1; cv <= RHO_MAX_C && steps < max_iter; cv++) {
        bn_t c, x, y, ys, q, d;
        bn_from_u64(&c, cv);
        bn_mod(&c, &c, n);
        bn_from_u64(&y, 2);
        bn_from_u64(&q, 1);
        bn_copy(&g, &one);
        uint64_t r = 1;

        while (g.n == 1 && g.limb[0] == 1 && steps < max_iter) {
            bn_copy(&x, &y);
            for (uint64_t i = 0; i < r && steps < max_iter; i++) {
                rho_step(&y, &c, &ctx);
                steps++;
            }
            for (uint64_t k = 0; k < r && g.n == 1 && g.limb[0] == 1 && steps < max_iter;
                 k += RHO_BATCH) {
                bn_copy(&ys, &y);
                uint64_t lim = r - k < RHO_BATCH ? r - k : RHO_BATCH;
                for (uint64_t i = 0; i < lim && steps < max_iter; i++) {
                    rho_step(&y, &c, &ctx);
                    steps++;
                    abs_diff(&d, &x, &y);
                    bn_mont_mul(&q, &q, &d, &ctx); /* the R^-1 factor is a unit */
                }
                bn_gcd(&g, &q, n);
            }
            r *= 2;
        }

        if (bn_cmp(&g, n) == 0) {
            /* the batch overshot: replay it one step at a time */
            do {
                rho_step(&ys, &c, &ctx);
                steps++;
                abs_diff(&d, &x, &ys);
                bn_gcd(&g, &d, n);
            } while (g.n == 1 && g.limb[0] == 1 && steps < max_iter);
        }
        if (!(g.n == 1 && g.limb[0] == 1) && bn_cmp(&g, n) != 0) {
            bn_copy(p, &g);
            fill_stats(stats, steps, t_start);
            return 1;
        }
        /* g == n (cycle mod p and mod q together) or out of steps: next c */
    }
    fill_stats(stats, steps, t_start);
    return 0;
}
