/* keycheck.c -- OWNER: Prathvin
 * Audits an RSA private key for known weak parameter choices and writes a report. */
#include "rsa.h"
#include <stdio.h>
#include <stdlib.h>

static void append_line(char *report, size_t cap, size_t *offset, const char *line)
{
    if (!report || cap == 0 || *offset >= cap) {
        return;
    }
    int written = snprintf(report + *offset, cap - *offset, "%s", line);
    if (written > 0) {
        size_t adv = (size_t)written;
        if (adv >= cap - *offset) {
            *offset = cap - 1;
        } else {
            *offset += adv;
        }
    }
}

/* Trial-divide (prime_val - 1) by all primes <= 1,000,000.
 * Returns 1 if completely 10^6-smooth (reduced value == 1), 0 otherwise. */
static int is_pm1_smooth(const bn_t *prime_val)
{
    if (!prime_val || bn_is_zero(prime_val)) {
        return 0;
    }

    bn_t one, cur, q, r, div;
    bn_from_u64(&one, 1);
    if (bn_sub(&cur, prime_val, &one) != 0 || bn_is_zero(&cur)) {
        return 0;
    }

    const uint32_t limit = 1000000u;
    uint8_t *is_comp = (uint8_t *)calloc(limit + 1u, 1);
    if (!is_comp) {
        return 0;
    }

    for (uint32_t i = 2; i * i <= limit; i++) {
        if (!is_comp[i]) {
            for (uint32_t j = i * i; j <= limit; j += i) {
                is_comp[j] = 1;
            }
        }
    }

    for (uint32_t p = 2; p <= limit; p++) {
        if (is_comp[p]) {
            continue;
        }
        if (bn_cmp(&cur, &one) == 0) {
            break;
        }
        bn_from_u64(&div, (uint64_t)p);
        while (bn_divmod(&q, &r, &cur, &div) == 0 && bn_is_zero(&r)) {
            bn_copy(&cur, &q);
        }
    }

    free(is_comp);
    return bn_cmp(&cur, &one) == 0 ? 1 : 0;
}

unsigned rsa_key_check(const rsa_priv *key, char *report, size_t cap)
{
    if (!key) {
        if (report && cap > 0) {
            snprintf(report, cap, "invalid key (NULL)\n");
        }
        return 0;
    }

    unsigned flags = 0;
    size_t offset = 0;
    if (report && cap > 0) {
        report[0] = '\0';
    }

    bn_t one, root_n, diff, thresh, min_e;
    bn_from_u64(&one, 1);
    bn_from_u64(&min_e, 65537);

    /* 1. Modulus size < 2048 bits */
    size_t mod_bits = key->bits ? key->bits : bn_bits(&key->n);
    if (mod_bits < 2048) {
        flags |= RSA_WEAK_SMALL_N;
        append_line(report, cap, &offset,
                    "WEAK_SMALL_N: modulus size is under 2048 bits\n");
    }

    /* 2. Small private exponent: d <= isqrt(N) */
    if (!bn_is_zero(&key->n) && !bn_is_zero(&key->d)) {
        bn_isqrt(&root_n, &key->n);
        if (bn_cmp(&key->d, &root_n) <= 0) {
            flags |= RSA_WEAK_SMALL_D;
            append_line(report, cap, &offset,
                        "WEAK_SMALL_D: private exponent d <= sqrt(N) (vulnerable to Wiener's attack)\n");
        }
    }

    /* 3. Close primes: |p - q| <= 2^(bits/2 - 100) */
    if (!bn_is_zero(&key->p) && !bn_is_zero(&key->q) && mod_bits >= 200) {
        if (bn_cmp(&key->p, &key->q) >= 0) {
            bn_sub(&diff, &key->p, &key->q);
        } else {
            bn_sub(&diff, &key->q, &key->p);
        }
        bn_shl(&thresh, &one, (mod_bits / 2) - 100);
        if (bn_cmp(&diff, &thresh) <= 0) {
            flags |= RSA_WEAK_CLOSE_PQ;
            append_line(report, cap, &offset,
                        "WEAK_CLOSE_PQ: |p - q| <= 2^(bits/2 - 100) (vulnerable to Fermat factorization)\n");
        }
    }

    /* 4. Smooth p-1 or q-1 (fully 10^6-smooth) */
    if ((!bn_is_zero(&key->p) && is_pm1_smooth(&key->p)) ||
        (!bn_is_zero(&key->q) && is_pm1_smooth(&key->q))) {
        flags |= RSA_WEAK_SMOOTH_PM1;
        append_line(report, cap, &offset,
                    "WEAK_SMOOTH_PM1: p-1 or q-1 is 10^6-smooth (vulnerable to Pollard p-1)\n");
    }

    /* 5. Small public exponent: e < 65537 */
    if (!bn_is_zero(&key->e) && bn_cmp(&key->e, &min_e) < 0) {
        flags |= RSA_WEAK_SMALL_E;
        append_line(report, cap, &offset,
                    "WEAK_SMALL_E: public exponent e < 65537 (vulnerable to broadcast/small-e attacks)\n");
    }

    if (flags == 0) {
        append_line(report, cap, &offset, "no weaknesses found\n");
    }

    return flags;
}
