/* wiener.c -- OWNER: Prathvin
 * Wiener's continued-fraction attack against small RSA private exponents (d < N^(1/4)/3). */
#include "attacks.h"
#include <time.h>

static double elapsed_seconds(struct timespec start, struct timespec end)
{
    return (double)(end.tv_sec - start.tv_sec) +
           (double)(end.tv_nsec - start.tv_nsec) * 1e-9;
}

int atk_wiener(bn_t *d_out, const rsa_pub *pub, atk_stats *stats)
{
    struct timespec t_start, t_end;
    timespec_get(&t_start, TIME_UTC);

    if (stats) {
        stats->iterations = 0;
        stats->seconds = 0.0;
    }

    if (!d_out || !pub || bn_is_zero(&pub->n) || bn_is_zero(&pub->e)) {
        return -1;
    }

    bn_t num, den, q, r;
    bn_t k_prev2, k_prev1, k_curr;
    bn_t d_prev2, d_prev1, d_curr;
    bn_t one, four, ed, ed_minus_1, rem, phi, s, s2, four_n, disc, root, root2, tmp;

    bn_copy(&num, &pub->e);
    bn_copy(&den, &pub->n);

    bn_from_u64(&one, 1);
    bn_from_u64(&four, 4);

    /* Convergent recurrences:
     * k[-2] = 0, k[-1] = 1
     * d[-2] = 1, d[-1] = 0 */
    bn_zero(&k_prev2);
    bn_from_u64(&k_prev1, 1);
    bn_from_u64(&d_prev2, 1);
    bn_zero(&d_prev1);

    uint64_t iter = 0;
    int found = 0;

    while (!bn_is_zero(&den)) {
        if (bn_divmod(&q, &r, &num, &den) != 0) {
            break;
        }

        /* k_curr = q * k_prev1 + k_prev2 */
        bn_mul(&tmp, &q, &k_prev1);
        bn_add(&k_curr, &tmp, &k_prev2);

        /* d_curr = q * d_prev1 + d_prev2 */
        bn_mul(&tmp, &q, &d_prev1);
        bn_add(&d_curr, &tmp, &d_prev2);

        iter++;

        if (!bn_is_zero(&k_curr)) {
            /* Check if (e * d_curr - 1) is divisible by k_curr */
            bn_mul(&ed, &pub->e, &d_curr);
            if (bn_sub(&ed_minus_1, &ed, &one) == 0) {
                if (bn_divmod(&phi, &rem, &ed_minus_1, &k_curr) == 0 && bn_is_zero(&rem)) {
                    /* s = N - phi + 1 */
                    if (bn_sub(&tmp, &pub->n, &phi) == 0) {
                        bn_add(&s, &tmp, &one);

                        /* disc = s^2 - 4*N */
                        bn_mul(&s2, &s, &s);
                        bn_mul(&four_n, &four, &pub->n);
                        if (bn_sub(&disc, &s2, &four_n) == 0) {
                            bn_isqrt(&root, &disc);
                            bn_mul(&root2, &root, &root);
                            if (bn_cmp(&root2, &disc) == 0) {
                                bn_copy(d_out, &d_curr);
                                found = 1;
                                break;
                            }
                        }
                    }
                }
            }
        }

        /* Advance continued fraction & convergents */
        bn_copy(&num, &den);
        bn_copy(&den, &r);
        bn_copy(&k_prev2, &k_prev1);
        bn_copy(&k_prev1, &k_curr);
        bn_copy(&d_prev2, &d_prev1);
        bn_copy(&d_prev1, &d_curr);
    }

    timespec_get(&t_end, TIME_UTC);
    if (stats) {
        stats->iterations = iter;
        stats->seconds = elapsed_seconds(t_start, t_end);
    }

    return found ? 1 : 0;
}
