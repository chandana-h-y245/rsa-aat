/* timing.c — OWNER: Yashas G S
 *
 * Timing attack on the deliberately leaky bn_modexp() (left-to-right
 * square-and-multiply over Montgomery multiplication with a branching
 * "extra reduction"), following
 *   P. Kocher, "Timing Attacks on Implementations of Diffie-Hellman, RSA,
 *   DSS, and Other Systems", CRYPTO 1996, and
 *   J.-F. Dhem, F. Koeune, P.-A. Leroux, P. Mestre, J.-J. Quisquater,
 *   J.-L. Willems, "A Practical Implementation of the Timing Attack",
 *   CARDIS 1998.
 *
 * Idea. The victim computes c^d mod n as
 *     a = 1;  for each bit of d from the top: a = a*a; if (bit) a = a*c;
 * where every product is a Montgomery product that sometimes needs one
 * extra subtraction of n ("extra reduction", ER) and then takes slightly
 * longer. Knowing the top bits of d, the attacker replays the computation
 * for every sample ciphertext up to the next unknown bit and predicts,
 * under each hypothesis for that bit, which samples get an ER in the next
 * operations. Only the correct hypothesis predicts ERs that really happened,
 * so only its prediction correlates with the measured times.
 *
 * Scoring (per bit i, after replaying the square of bit i to state s):
 *   D1 = ER(s*c) + ER((s*c)^2)    operations if bit i = 1
 *   D0 = ER(s^2)                  operation  if bit i = 0
 * and, per hypothesis h, the least-squares fit
 *   T = alpha + beta*f + delta*K + gamma_h*D_h
 * where f = c/n (Montgomery form; a larger c means more ERs in EVERY
 * multiply, a bias shared by both hypotheses) and K = number of ERs already
 * known from the replayed prefix (Kocher's variance reduction). gamma_h is
 * about the cost of one ER if h is right and about 0 if wrong (fitting f
 * and K jointly also absorbs the correlation between neighbouring ERs).
 * The larger gamma wins. After a wrong decision the replay diverges and
 * both gammas collapse towards 0 relative to delta; the attack then
 * backtracks, flipping the least certain decisions just above the collapse
 * one at a time (Dhem et al.'s error detection and correction).
 * The last bit has no following square; it is settled, together with an
 * end-to-end check, by verifying the candidate d against the public key.
 *
 * The attacker only uses public data (n, e), the timings, and its own
 * bignum arithmetic: the Montgomery product and its ER flag are recomputed
 * here with ordinary multiplications (CIOS yields the same pre-subtraction
 * value (a*b + q*n)/R with q = a*b*(-n^-1) mod R).
 *
 * Practical limits: the signal per ER is a few nanoseconds, so wall-clock
 * attacks need reduced key sizes (e.g. 64-128-bit moduli) and tens of
 * thousands of samples; see the test for the parameters used.
 */
#include "attacks.h"

#include <stdlib.h>
#include <time.h>

/* Each ciphertext is timed this many times (in separate passes over all
 * samples) and the minimum is kept, which filters scheduler noise. */
#define ATK_TIMING_REPEATS 5
/* Known bits needed before delta is trusted for error detection. */
#define ATK_TIMING_WINDOW 16
/* Both gammas below this fraction of delta, twice in a row -> backtrack. */
#define ATK_TIMING_COLLAPSE 0.35
/* Initial window (in bits above the collapse) searched for the decision
 * to flip; it doubles each time it is exhausted. */
#define ATK_TIMING_LOOKBACK 8

typedef struct {
    bn_t n;        /* modulus                               */
    bn_t nprime;   /* -n^-1 mod R                           */
    bn_t r2;       /* R^2 mod n                             */
    size_t s;      /* limbs of n; R = 2^(32 s)              */
} sim_ctx;

static double now_seconds(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* x mod R: keep the low s limbs */
static void low_limbs(bn_t *r, const bn_t *x, size_t s)
{
    bn_copy(r, x);
    if (r->n > s)
        r->n = s;
    while (r->n > 0 && r->limb[r->n - 1] == 0)
        r->n--;
}

static int sim_init(sim_ctx *sc, const bn_t *n)
{
    bn_mont_ctx mc;
    bn_t R, inv;
    if (bn_mont_init(&mc, n) != 0)
        return -1;
    if (2 * mc.nlimbs + 1 > BN_MAX_LIMBS) /* a*b + q*n needs 2s+1 limbs */
        return -1;
    sc->s = mc.nlimbs;
    bn_copy(&sc->n, n);
    bn_copy(&sc->r2, &mc.r2);
    bn_from_u64(&R, 1);
    bn_shl(&R, &R, 32 * sc->s);
    if (bn_modinv(&inv, n, &R) != 0)
        return -1;
    bn_sub(&sc->nprime, &R, &inv); /* inv != 0 since n is odd */
    return 0;
}

/* out = a*b*R^-1 mod n exactly as the victim computes it; returns 1 if the
 * victim's code performs the extra reduction for these operands. */
static int sim_mont(bn_t *out, const bn_t *a, const bn_t *b, const sim_ctx *sc)
{
    bn_t t, q, u;
    bn_mul(&t, a, b);
    low_limbs(&q, &t, sc->s);
    bn_mul(&q, &q, &sc->nprime);
    low_limbs(&q, &q, sc->s);
    bn_mul(&u, &q, &sc->n);
    bn_add(&u, &u, &t);
    bn_shr(&u, &u, 32 * sc->s);
    if (bn_cmp(&u, &sc->n) >= 0) {
        bn_sub(out, &u, &sc->n);
        return 1;
    }
    bn_copy(out, &u);
    return 0;
}

/* a/n as a double in [0, 1), from the top 53 bits */
static double ratio(const bn_t *a, const bn_t *n)
{
    size_t nb = bn_bits(n);
    bn_t x, y;
    if (nb > 53) {
        bn_shr(&x, a, nb - 53);
        bn_shr(&y, n, nb - 53);
    } else {
        bn_copy(&x, a);
        bn_copy(&y, n);
    }
    return (double)bn_to_u64(&x) / (double)bn_to_u64(&y);
}

/* Multiple linear regression of T on the regressors
 *   v = (1, f, K, D0, D1)
 * accumulated as normal-equation moments; each hypothesis h is fitted on
 * (1, f, K, Dh). */
#define NV 5
typedef struct { double m[NV][NV], b[NV]; } mreg;

static void mreg_add(mreg *r, const double v[NV], double y)
{
    for (int p = 0; p < NV; p++) {
        r->b[p] += v[p] * y;
        for (int q = 0; q < NV; q++)
            r->m[p][q] += v[p] * v[q];
    }
}

/* Solve the normal equations restricted to regressors idx[0..3] by
 * Gaussian elimination with partial pivoting. A (near-)collinear
 * regressor gets coefficient 0. */
static void mreg_fit(const mreg *r, const int idx[4], double coef[4])
{
    double A[4][5];
    int ok[4] = {1, 1, 1, 1};
    for (int p = 0; p < 4; p++) {
        for (int q = 0; q < 4; q++)
            A[p][q] = r->m[idx[p]][idx[q]];
        A[p][4] = r->b[idx[p]];
        coef[p] = 0.0;
    }
    int row_of[4];
    for (int col = 0, row = 0; col < 4; col++) {
        int piv = -1;
        double best = 0.0;
        for (int p = row; p < 4; p++) {
            double v = A[p][col] < 0 ? -A[p][col] : A[p][col];
            if (v > best) {
                best = v;
                piv = p;
            }
        }
        double scale = r->m[idx[col]][idx[col]];
        if (piv < 0 || best <= 1e-9 * (scale > 1.0 ? scale : 1.0)) {
            ok[col] = 0;
            row_of[col] = -1;
            continue;
        }
        for (int q = 0; q < 5; q++) {
            double t = A[row][q];
            A[row][q] = A[piv][q];
            A[piv][q] = t;
        }
        for (int p = 0; p < 4; p++) {
            if (p == row)
                continue;
            double fct = A[p][col] / A[row][col];
            for (int q = col; q < 5; q++)
                A[p][q] -= fct * A[row][q];
        }
        row_of[col] = row++;
    }
    for (int col = 0; col < 4; col++)
        if (ok[col])
            coef[col] = A[row_of[col]][4] / A[row_of[col]][col];
}

typedef struct {
    const sim_ctx *sc;
    size_t N, K;
    const double *T;  /* time per sample                               */
    const double *f;  /* c_j / n in Montgomery form (multiply ER bias) */
    const bn_t *x;    /* c_j in Montgomery form                        */
    bn_t *acc;        /* replay state per sample                       */
    bn_t *alt;        /* scratch: state under the other hypothesis     */
    int *kn;          /* known ERs per sample (replayed prefix)        */
    int *em;          /* ER of the multiply if bit = 1                 */
    int *bits;        /* bits[i] of d, i = K-1 .. 0                    */
    double *margin;   /* |gamma1 - gamma0| per decided bit             */
} attack_state;

/* Replay all samples through bits K-1 .. from+1 (already in st->bits),
 * then decide bits from .. 1, forcing bit `from` to `force` if force >= 0.
 * Returns 0 if it reached bit 1, otherwise the bit at which both
 * hypotheses stopped explaining the timings (a sign that an earlier
 * decision was wrong). */
static size_t decide_bits(attack_state *st, size_t from, int force)
{
    const sim_ctx *sc = st->sc;
    size_t N = st->N, K = st->K;
    bn_t one, tmp;
    bn_from_u64(&one, 1);

    for (size_t j = 0; j < N; j++) {
        bn_t *a = &st->acc[j];
        int k = sim_mont(a, &one, &sc->r2, sc); /* 1 in Montgomery form */
        k += sim_mont(a, a, a, sc);              /* top bit: square ... */
        k += sim_mont(a, a, &st->x[j], sc);      /* ... and multiply    */
        for (size_t i = K - 1; i-- > from + 1;) {
            k += sim_mont(a, a, a, sc);
            if (st->bits[i])
                k += sim_mont(a, a, &st->x[j], sc);
        }
        st->kn[j] = k;
    }

    static const int idx0[4] = {0, 1, 2, 3}, idx1[4] = {0, 1, 2, 4};
    int weak = 0;
    for (size_t i = from + 1; i-- > 1;) {
        mreg r;
        for (int p = 0; p < NV; p++) {
            r.b[p] = 0;
            for (int q = 0; q < NV; q++)
                r.m[p][q] = 0;
        }
        for (size_t j = 0; j < N; j++) {
            bn_t *a = &st->acc[j];
            st->kn[j] += sim_mont(a, a, a, sc);          /* square of bit i: known */
            bn_copy(&st->alt[j], a);                     /* state if bit i = 0      */
            int d0 = sim_mont(&tmp, a, a, sc);           /* next square if 0        */
            st->em[j] = sim_mont(a, a, &st->x[j], sc);   /* multiply if 1           */
            int d1 = st->em[j] + sim_mont(&tmp, a, a, sc); /* + next square if 1    */
            double v[NV] = {1.0, st->f[j], (double)st->kn[j], (double)d0, (double)d1};
            mreg_add(&r, v, st->T[j]);
        }
        double c0[4], c1[4];
        mreg_fit(&r, idx0, c0);
        mreg_fit(&r, idx1, c1);
        double g0 = c0[3], g1 = c1[3];
        int bit = g1 > g0;
        if (i == from && force >= 0)
            bit = force;
        st->bits[i] = bit;
        st->margin[i] = g1 > g0 ? g1 - g0 : g0 - g1;
        for (size_t j = 0; j < N; j++) {
            if (bit)
                st->kn[j] += st->em[j];
            else
                bn_copy(&st->acc[j], &st->alt[j]);
        }

        /* error detection: once enough bits are known, delta (the
         * coefficient of K) is reliable; if neither hypothesis explains
         * a meaningful fraction of it twice in a row, we are off track */
        double delta = bit ? c1[2] : c0[2];
        double best = g1 > g0 ? g1 : g0;
        if (K - 1 - i > ATK_TIMING_WINDOW && delta > 0 &&
            best < ATK_TIMING_COLLAPSE * delta) {
            if (++weak >= 2)
                return i;
        } else {
            weak = 0;
        }
    }
    return 0;
}

/* Assemble d from st->bits (bits K-1..1) plus the given lowest bit. */
static void build_d(bn_t *d, const attack_state *st, int bit0)
{
    bn_t one;
    bn_from_u64(&one, 1);
    bn_zero(d);
    for (size_t i = st->K; i-- > 1;) {
        bn_shl(d, d, 1);
        if (st->bits[i])
            bn_add(d, d, &one);
    }
    bn_shl(d, d, 1);
    if (bit0)
        bn_add(d, d, &one);
}

/* Try both values of the last bit against a known (m, m^e) pair. */
static int finish(bn_t *d, const attack_state *st, const bn_t *n,
                  const bn_t *msg, const bn_t *ct)
{
    bn_t got;
    for (int b0 = 1; b0 >= 0; b0--) { /* RSA d is odd: try 1 first */
        build_d(d, st, b0);
        bn_modexp(&got, ct, d, n);
        if (bn_cmp(&got, msg) == 0)
            return 1;
    }
    build_d(d, st, 1);
    return 0;
}

/* Recover d (assumed to be exactly key_bits bits long, so its top bit is 1)
 * from `samples` random ciphertexts, each timed ATK_TIMING_REPEATS times
 * through `oracle`. Returns 1 if the recovered d verifies against pub,
 * 0 if not (d_guess then holds the best guess), -1 on bad arguments, an
 * unsupported modulus, or an allocation/randomness failure.
 * stats->iterations counts oracle calls. */
int atk_timing(bn_t *d_guess, const rsa_pub *pub, atk_timing_oracle oracle, void *ctx,
               size_t samples, size_t key_bits, atk_stats *stats)
{
    double t_start = now_seconds();
    uint64_t calls = 0;
    int ret = -1;
    sim_ctx sc;
    attack_state st;
    bn_t *c = NULL, *x = NULL, *acc = NULL, *alt = NULL;
    double *T = NULL, *f = NULL, *margin = NULL;
    int *kn = NULL, *em = NULL, *bits = NULL, *tried = NULL, *base_bits = NULL;
    double *base_margin = NULL;

    if (!d_guess || !pub || !oracle || samples < 16 || key_bits < 3 ||
        key_bits > bn_bits(&pub->n) || sim_init(&sc, &pub->n) != 0)
        goto out;

    c = malloc(samples * sizeof *c);
    x = malloc(samples * sizeof *x);
    acc = malloc(samples * sizeof *acc);
    alt = malloc(samples * sizeof *alt);
    T = malloc(samples * sizeof *T);
    kn = malloc(samples * sizeof *kn);
    f = malloc(samples * sizeof *f);
    em = malloc(samples * sizeof *em);
    margin = calloc(key_bits, sizeof *margin);
    bits = calloc(key_bits, sizeof *bits);
    tried = calloc(key_bits, sizeof *tried);
    base_bits = calloc(key_bits, sizeof *base_bits);
    base_margin = calloc(key_bits, sizeof *base_margin);
    if (!c || !x || !acc || !alt || !T || !f || !kn || !em ||
        !margin || !bits || !tried || !base_bits || !base_margin)
        goto out;

    /* 1. random ciphertexts in [0, n); time each, keep the minimum */
    bn_t zero;
    bn_zero(&zero);
    for (size_t j = 0; j < samples; j++) {
        if (bn_rand_range(&c[j], &zero, &pub->n) != 0)
            goto out;
        T[j] = -1.0;
    }
    for (int rep = 0; rep < ATK_TIMING_REPEATS; rep++) {
        for (size_t j = 0; j < samples; j++) {
            double t = (double)oracle(&c[j], ctx);
            calls++;
            if (T[j] < 0 || t < T[j])
                T[j] = t;
        }
    }

    /* 2. Montgomery form, as the victim converts them */
    for (size_t j = 0; j < samples; j++) {
        sim_mont(&x[j], &c[j], &sc.r2, &sc);
        f[j] = ratio(&x[j], &pub->n);
    }

    /* a known message/ciphertext pair for verifying candidates */
    bn_t msg, ct;
    bn_from_u64(&msg, 2);
    bn_modexp(&ct, &msg, &pub->e, &pub->n);

    st.sc = &sc;
    st.N = samples;
    st.K = key_bits;
    st.T = T;
    st.x = x;
    st.acc = acc;
    st.alt = alt;
    st.kn = kn;
    st.f = f;
    st.em = em;
    st.bits = bits;
    st.margin = margin;
    bits[key_bits - 1] = 1;

    /* 3. bit-by-bit recovery from the top, with backtracking.
     *    `base` is the best configuration so far: its decisions hold down to
     *    bit `cp` (where they collapsed; 0 = all bits decided but the key
     *    did not verify). Each trial flips ONE untried decision of base in
     *    the window just above cp and re-derives the bits below it; a trial
     *    that gets further becomes the new base. The window widens when it
     *    is exhausted, and resets on progress. */
    ret = 0;
    size_t cp = decide_bits(&st, key_bits - 2, -1);
    if (cp == 0 && finish(d_guess, &st, &pub->n, &msg, &ct)) {
        ret = 1;
        goto out;
    }
    for (size_t k = 0; k < key_bits; k++) {
        base_bits[k] = bits[k];
        base_margin[k] = margin[k];
    }
    size_t window = ATK_TIMING_LOOKBACK, budget = 2 * key_bits;
    while (budget-- > 0) {
        size_t pick = 0;
        double lo = -1.0;
        for (size_t k = cp + 1; k <= cp + window && k + 1 < key_bits; k++) {
            if (!tried[k] && (lo < 0 || base_margin[k] < lo)) {
                lo = base_margin[k];
                pick = k;
            }
        }
        if (lo < 0) {
            if (cp + window + 1 >= key_bits)
                break; /* every decision above cp has been tried */
            window *= 2;
            budget++; /* widening is not a trial */
            continue;
        }
        tried[pick] = 1;
        for (size_t k = 0; k < key_bits; k++)
            bits[k] = base_bits[k];
        size_t stop = decide_bits(&st, pick, !base_bits[pick]);
        if (stop == 0 && finish(d_guess, &st, &pub->n, &msg, &ct)) {
            ret = 1;
            goto out;
        }
        if (stop < cp) { /* progress: adopt this configuration */
            cp = stop;
            for (size_t k = 0; k < key_bits; k++) {
                base_bits[k] = bits[k];
                base_margin[k] = margin[k];
                tried[k] = 0;
            }
            window = ATK_TIMING_LOOKBACK;
        }
    }
    for (size_t k = 0; k < key_bits; k++)
        bits[k] = base_bits[k];
    build_d(d_guess, &st, 1); /* best guess */

out:
    if (stats) {
        stats->iterations = calls;
        stats->seconds = now_seconds() - t_start;
    }
    free(c);
    free(x);
    free(acc);
    free(alt);
    free(T);
    free(kn);
    free(f);
    free(em);
    free(margin);
    free(bits);
    free(tried);
    free(base_bits);
    free(base_margin);
    return ret;
}
