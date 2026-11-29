/* attacks.h — cryptanalytic attacks on our own RSA
 * OWNERS: Wiener -> Prathvin | Fermat, Pollard p-1 -> Chandana H Y
 *         Hastad, common modulus -> Kushal Kn | timing -> Yashas G S
 * FROZEN INTERFACE. Every attack returns 1 on success, 0 on failure, -1 on error,
 * and fills `stats` (may be NULL) so the test log and benchmarks share one format.
 */
#ifndef ATTACKS_H
#define ATTACKS_H

#include "rsa.h"

typedef struct {
    uint64_t iterations;   /* attack-specific: convergents, Fermat steps, samples ... */
    double   seconds;
} atk_stats;

/* Wiener: recover d from (n, e) when d < N^(1/4)/3 */
int atk_wiener(bn_t *d_out, const rsa_pub *pub, atk_stats *stats);

/* Fermat: factor n when |p - q| is small */
int atk_fermat(bn_t *p, bn_t *q, const bn_t *n, uint64_t max_iter, atk_stats *stats);

/* Pollard p-1: factor n when p-1 is B-smooth */
int atk_pollard_pm1(bn_t *p, const bn_t *n, uint32_t bound, atk_stats *stats);

/* Direct factoring (small keys): Pollard's rho, Brent's variant. Needs about
 * sqrt(p) steps for the smaller prime p, so only small moduli fall.
 * max_iter limits the number of polynomial steps.
 * ADDED 2026-11-29 (Chandana) after the interface freeze; nothing existing changed. */
int atk_pollard_rho(bn_t *p, const bn_t *n, uint64_t max_iter, atk_stats *stats);

/* Hastad broadcast, e = 3: same m encrypted under three coprime moduli */
int atk_hastad(bn_t *m, const bn_t c[3], const bn_t n[3], atk_stats *stats);

/* Common modulus: same m, same n, coprime e1, e2 */
int atk_common_modulus(bn_t *m, const bn_t *c1, const bn_t *c2, const bn_t *n,
                       const bn_t *e1, const bn_t *e2, atk_stats *stats);

/* Timing: recover bits of d by timing decryptions through an oracle.
 * The oracle decrypts c and returns elapsed cycles (rdtsc / clock_gettime). */
typedef uint64_t (*atk_timing_oracle)(const bn_t *c, void *ctx);
int atk_timing(bn_t *d_guess, const rsa_pub *pub, atk_timing_oracle oracle, void *ctx,
               size_t samples, size_t key_bits, atk_stats *stats);

#endif
