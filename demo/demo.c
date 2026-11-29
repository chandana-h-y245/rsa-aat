/* demo.c — live demonstration of every attack and countermeasure. OWNER: Chandana H Y
 *
 * For each row of the README table:
 *   weak key -> encrypt a secret message -> attack breaks it and reads the message
 *   hardened key / countermeasure -> the same attack fails
 * plus the weak-key checker.
 *
 *   make demo                       run everything (about 15 s)
 *   ./build/demo --pause            wait for Enter between sections (for presenting)
 *   ./build/demo fermat timing      run only the named sections
 *
 * Sections: wiener fermat pollard rho hastad common timing keycheck
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "attacks.h"

static int pause_between;
static int failures;

static const char SECRET[] = "attack at dawn";

/* ------------------------------------------------------------------ */
/* small helpers                                                        */
/* ------------------------------------------------------------------ */

static double now_seconds(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void header(const char *title, const char *weakness, const char *fix)
{
    printf("\n==============================================================\n");
    printf(" %s\n", title);
    printf("   weak setting : %s\n", weakness);
    printf("   countermeasure: %s\n", fix);
    printf("==============================================================\n");
}

static void wait_enter(void)
{
    if (!pause_between)
        return;
    printf("\n[press Enter to continue]");
    fflush(stdout);
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF) {
    }
}

/* Expected outcome check: prints the verdict and counts surprises. */
static void verdict(int ok, const char *good, const char *bad)
{
    printf("   => %s\n", ok ? good : bad);
    if (!ok)
        failures++;
}

static void bits_hex(const char *label, const bn_t *x)
{
    char s[2400];
    bn_to_hex(x, s, sizeof s);
    size_t len = strlen(s);
    if (len > 48)
        printf("   %-14s %zu bits  0x%.20s...%s\n", label, bn_bits(x), s, s + len - 12);
    else
        printf("   %-14s %zu bits  0x%s\n", label, bn_bits(x), s);
}

/* The secret message as a number (fits in any key >= 128 bits). */
static void secret_number(bn_t *m)
{
    bn_from_bytes(m, (const uint8_t *)SECRET, strlen(SECRET));
}

/* Print a recovered message number as text. */
static void print_message(const char *label, const bn_t *m)
{
    uint8_t buf[64];
    size_t len = (bn_bits(m) + 7) / 8;
    if (len == 0 || len > sizeof buf - 1 || bn_to_bytes(m, buf, len) != 0) {
        printf("   %-14s (not readable text)\n", label);
        return;
    }
    for (size_t i = 0; i < len; i++)
        if (buf[i] < 32 || buf[i] > 126) {
            printf("   %-14s (not readable text)\n", label);
            return;
        }
    buf[len] = 0;
    printf("   %-14s \"%s\"\n", label, (char *)buf);
}

/* From one prime factor p of n, rebuild d and decrypt c. */
static void decrypt_with_factor(bn_t *m, const bn_t *c, const bn_t *p,
                                const bn_t *n, const bn_t *e)
{
    bn_t q, one, pm1, qm1, phi, d;
    bn_from_u64(&one, 1);
    bn_divmod(&q, NULL, n, p);
    bn_sub(&pm1, p, &one);
    bn_sub(&qm1, &q, &one);
    bn_mul(&phi, &pm1, &qm1);
    bn_modinv(&d, e, &phi);
    bn_modexp(m, c, &d, n);
}

static int keygen_or_die(rsa_priv *k, rsa_keygen_cfg cfg, const char *what)
{
    if (rsa_keygen(k, &cfg) != 0) {
        printf("   key generation failed for %s\n", what);
        failures++;
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* sections                                                             */
/* ------------------------------------------------------------------ */

static void demo_wiener(void)
{
    header("1. Wiener's attack (small private exponent d)",
           "d < N^(1/4) / 3 (chosen to make decryption fast)",
           "d > N^(1/2)  (hardened key generation)");
    rsa_priv weak, hard;
    rsa_pub pub;
    bn_t m, c, d, out;
    atk_stats st;
    if (keygen_or_die(&weak, (rsa_keygen_cfg){ .bits = 512, .weak_small_d = 1 }, "weak key"))
        return;
    rsa_pub_from_priv(&pub, &weak);
    secret_number(&m);
    rsa_encrypt_raw(&c, &m, &pub);
    printf(" Weak 512-bit key: the attacker only sees (N, e) and the ciphertext.\n");
    bits_hex("public e", &weak.e);
    bits_hex("secret d", &weak.d);
    int r = atk_wiener(&d, &pub, &st);
    printf("   attack: %s after %llu continued-fraction convergents, %.4f s\n",
           r == 1 ? "d RECOVERED" : "failed", (unsigned long long)st.iterations, st.seconds);
    if (r == 1) {
        bn_modexp(&out, &c, &d, &pub.n);
        print_message("decrypted:", &out);
    }
    verdict(r == 1 && bn_cmp(&d, &weak.d) == 0, "BROKEN: private key recovered from the public key",
            "unexpected: attack did not recover d");

    printf("\n Hardened 512-bit key (d > sqrt(N)):\n");
    if (keygen_or_die(&hard, (rsa_keygen_cfg){ .bits = 512, .e = 65537, .hardened = 1 }, "hardened key"))
        return;
    rsa_pub_from_priv(&pub, &hard);
    bits_hex("secret d", &hard.d);
    r = atk_wiener(&d, &pub, &st);
    printf("   attack: %s after %llu convergents\n", r == 1 ? "d recovered" : "no d found",
           (unsigned long long)st.iterations);
    verdict(r == 0, "SAFE: Wiener's attack fails", "unexpected: hardened key broken");
}

static void demo_fermat(void)
{
    header("2. Fermat factorisation (p and q too close)",
           "q chosen as the next prime after p",
           "|p - q| > 2^(bits/2 - 100)  (hardened key generation)");
    rsa_priv weak, hard;
    rsa_pub pub;
    bn_t m, c, p, q, out, diff;
    atk_stats st;
    if (keygen_or_die(&weak, (rsa_keygen_cfg){ .bits = 512, .e = 65537, .weak_close_pq = 1 }, "weak key"))
        return;
    rsa_pub_from_priv(&pub, &weak);
    secret_number(&m);
    rsa_encrypt_raw(&c, &m, &pub);
    bn_sub(&diff, &weak.p, &weak.q);
    printf(" Weak 512-bit key:\n");
    bits_hex("p - q", &diff);
    int r = atk_fermat(&p, &q, &pub.n, 1000000, &st);
    printf("   attack: %s in %llu step(s), %.4f s\n", r == 1 ? "N FACTORED" : "failed",
           (unsigned long long)st.iterations, st.seconds);
    if (r == 1) {
        decrypt_with_factor(&out, &c, &p, &pub.n, &pub.e);
        print_message("decrypted:", &out);
    }
    verdict(r == 1, "BROKEN: N factored, private key rebuilt", "unexpected: not factored");

    printf("\n Hardened 512-bit key:\n");
    if (keygen_or_die(&hard, (rsa_keygen_cfg){ .bits = 512, .e = 65537, .hardened = 1 }, "hardened key"))
        return;
    bn_sub(&diff, &hard.p, &hard.q);
    bits_hex("p - q", &diff);
    r = atk_fermat(&p, &q, &hard.n, 1000000, &st);
    printf("   attack: %s after %llu steps, %.3f s\n", r == 1 ? "factored" : "gave up",
           (unsigned long long)st.iterations, st.seconds);
    verdict(r == 0, "SAFE: Fermat's method gets nowhere", "unexpected: hardened key factored");
}

static void demo_pollard(void)
{
    header("3. Pollard p-1 (p-1 has only small prime factors)",
           "p - 1 = 2 x (primes below 100 000)",
           "p - 1 has a large prime factor (hardened key generation)");
    rsa_priv weak, hard;
    rsa_pub pub;
    bn_t m, c, p, out;
    atk_stats st;
    if (keygen_or_die(&weak, (rsa_keygen_cfg){ .bits = 512, .e = 65537, .weak_smooth_pm1 = 1,
                                                .smooth_bound = 100000 }, "weak key"))
        return;
    rsa_pub_from_priv(&pub, &weak);
    secret_number(&m);
    rsa_encrypt_raw(&c, &m, &pub);
    printf(" Weak 512-bit key, bound B = 100 000:\n");
    int r = atk_pollard_pm1(&p, &pub.n, 100000, &st);
    printf("   attack: %s after %llu prime powers, %.3f s\n", r == 1 ? "N FACTORED" : "failed",
           (unsigned long long)st.iterations, st.seconds);
    if (r == 1) {
        decrypt_with_factor(&out, &c, &p, &pub.n, &pub.e);
        print_message("decrypted:", &out);
    }
    verdict(r == 1, "BROKEN: N factored, private key rebuilt", "unexpected: not factored");

    printf("\n Hardened 512-bit key, same bound:\n");
    if (keygen_or_die(&hard, (rsa_keygen_cfg){ .bits = 512, .e = 65537, .hardened = 1 }, "hardened key"))
        return;
    r = atk_pollard_pm1(&p, &hard.n, 100000, &st);
    printf("   attack: %s after %llu prime powers, %.3f s\n", r == 1 ? "factored" : "gave up",
           (unsigned long long)st.iterations, st.seconds);
    verdict(r == 0, "SAFE: Pollard p-1 finds nothing", "unexpected: hardened key factored");
}

static void demo_rho(void)
{
    header("4. Direct factoring of small keys (Pollard's rho)",
           "key too small",
           "2048-bit keys (work grows ~16x for every 16 extra bits)");
    bn_t p, m, c, out;
    atk_stats st;
    const size_t sizes[] = { 64, 80, 96 };
    for (int i = 0; i < 3; i++) {
        rsa_priv k;
        rsa_pub pub;
        if (keygen_or_die(&k, (rsa_keygen_cfg){ .bits = sizes[i], .e = 65537 }, "small key"))
            return;
        rsa_pub_from_priv(&pub, &k);
        bn_from_u64(&m, 0xC0FFEE);                 /* small keys: short message */
        rsa_encrypt_raw(&c, &m, &pub);
        int r = atk_pollard_rho(&p, &pub.n, 4000000000ull, &st);
        if (r == 1)
            decrypt_with_factor(&out, &c, &p, &pub.n, &pub.e);
        printf("   %3zu-bit key: %s in %6.3f s (%llu steps)%s\n", sizes[i],
               r == 1 ? "FACTORED" : "not factored", st.seconds, (unsigned long long)st.iterations,
               r == 1 && bn_cmp(&out, &m) == 0 ? ", message 0xC0FFEE recovered" : "");
        if (r != 1)
            failures++;
    }
    printf("   => BROKEN: small keys fall in seconds, and each +16 bits costs ~16x more\n");

    printf("\n 2048-bit key, 100 000 steps:\n");
    rsa_priv big;
    if (keygen_or_die(&big, (rsa_keygen_cfg){ .bits = 2048, .e = 65537, .hardened = 1 }, "2048-bit key"))
        return;
    int r = atk_pollard_rho(&p, &big.n, 100000, &st);
    printf("   attack: %s after %llu steps, %.2f s\n", r == 1 ? "factored" : "nothing found",
           (unsigned long long)st.iterations, st.seconds);
    verdict(r == 0, "SAFE: a 2048-bit key is far out of reach", "unexpected: 2048-bit key factored");
}

static void demo_hastad(void)
{
    header("5. Hastad broadcast attack (e = 3, same message to three people)",
           "e = 3 with no padding",
           "randomized padding (and e = 65537)");
    rsa_priv k[3];
    bn_t n[3], c[3], m, out;
    atk_stats st;
    for (int i = 0; i < 3; i++) {
        if (keygen_or_die(&k[i], (rsa_keygen_cfg){ .bits = 512, .e = 3 }, "e = 3 key"))
            return;
        bn_copy(&n[i], &k[i].n);
    }
    secret_number(&m);
    for (int i = 0; i < 3; i++) {
        rsa_pub pub;
        rsa_pub_from_priv(&pub, &k[i]);
        rsa_encrypt_raw(&c[i], &m, &pub);
    }
    printf(" Same message sent to 3 people, each with their own 512-bit key and e = 3:\n");
    int r = atk_hastad(&out, c, n, &st);
    printf("   attack: CRT + cube root, %.4f s\n", st.seconds);
    if (r == 1)
        print_message("recovered:", &out);
    verdict(r == 1 && bn_cmp(&out, &m) == 0, "BROKEN: message read without any private key",
            "unexpected: message not recovered");

    printf("\n Same message, but each copy padded with fresh randomness (rsa_pad):\n");
    for (int i = 0; i < 3; i++) {
        rsa_pub pub;
        bn_t em;
        rsa_pub_from_priv(&pub, &k[i]);
        size_t kb = (bn_bits(&k[i].n) + 7) / 8;
        rsa_pad(&em, (const uint8_t *)SECRET, strlen(SECRET), kb);
        rsa_encrypt_raw(&c[i], &em, &pub);
    }
    r = atk_hastad(&out, c, n, &st);
    printf("   attack: %s\n", r == 1 ? "recovered something" : "cube root is not exact: nothing recovered");
    verdict(r == 0, "SAFE: padding defeats Hastad", "unexpected: padded message recovered");

    rsa_priv hk;
    rsa_keygen_cfg hc = { .bits = 512, .e = 3, .hardened = 1 };
    printf("   hardened key generation with e = 3: %s\n",
           rsa_keygen(&hk, &hc) == 0 ? "accepted (unexpected)" : "REJECTED (requires e >= 65537)");
}

static void demo_common(void)
{
    header("6. Common-modulus attack (same N, two public exponents)",
           "two users share one modulus N",
           "a unique N for every user");
    rsa_priv k1, k2, k3;
    bn_t m, c1, c2, out;
    atk_stats st;
    if (keygen_or_die(&k1, (rsa_keygen_cfg){ .bits = 512, .e = 65537 }, "key 1"))
        return;
    if (rsa_keygen_shared_modulus(&k2, &k1, 65539) != 0) {
        printf("   could not build the shared-modulus key\n");
        failures++;
        return;
    }
    secret_number(&m);
    rsa_pub p1, p2;
    rsa_pub_from_priv(&p1, &k1);
    rsa_pub_from_priv(&p2, &k2);
    rsa_encrypt_raw(&c1, &m, &p1);
    rsa_encrypt_raw(&c2, &m, &p2);
    printf(" Same message encrypted for two users who share N (e1 = 65537, e2 = 65539):\n");
    int r = atk_common_modulus(&out, &c1, &c2, &p1.n, &p1.e, &p2.e, &st);
    printf("   attack: Bezout coefficients from extended Euclid, %.4f s\n", st.seconds);
    if (r == 1)
        print_message("recovered:", &out);
    verdict(r == 1 && bn_cmp(&out, &m) == 0, "BROKEN: message read without any private key",
            "unexpected: message not recovered");

    printf("\n Second user gets their own N instead:\n");
    if (keygen_or_die(&k3, (rsa_keygen_cfg){ .bits = 512, .e = 65539 }, "key 3"))
        return;
    rsa_pub p3;
    rsa_pub_from_priv(&p3, &k3);
    rsa_encrypt_raw(&c2, &m, &p3);
    r = atk_common_modulus(&out, &c1, &c2, &p1.n, &p1.e, &p3.e, &st);
    print_message("attack output:", &out);
    verdict(bn_cmp(&out, &m) != 0, "SAFE: with different moduli the attack only produces garbage",
            "unexpected: message recovered");
}

/* High-resolution clock for the timing oracle. timespec_get has nanosecond
 * resolution on Linux but only microseconds on macOS, which hides the
 * few-nanosecond signal (the timing test failed on a MacBook Air). On macOS
 * use mach_absolute_time instead (about 42 ns per tick on Apple Silicon). */
#if defined(__APPLE__)
#include <mach/mach_time.h>
static uint64_t oracle_now_ns(void)
{
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0)
        mach_timebase_info(&tb);
    return mach_absolute_time() * tb.numer / tb.denom;
}
#else
static uint64_t oracle_now_ns(void)
{
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
#endif

typedef struct { const rsa_priv *key; rsa_dec_mode mode; } timing_ctx;

static uint64_t timing_oracle(const bn_t *c, void *vctx)
{
    const timing_ctx *t = vctx;
    bn_t m;
    uint64_t a = oracle_now_ns();
    rsa_decrypt_raw(&m, c, t->key, t->mode);
    return oracle_now_ns() - a;
}

static void demo_timing(void)
{
    header("7. Timing attack (decryption time leaks the key)",
           "square-and-multiply: extra work for every 1-bit of d",
           "constant-time Montgomery ladder (+ blinding)");
    rsa_priv k;
    rsa_pub pub;
    bn_t d;
    atk_stats st;
    if (keygen_or_die(&k, (rsa_keygen_cfg){ .bits = 64, .e = 65537 }, "64-bit key"))
        return;
    rsa_pub_from_priv(&pub, &k);
    printf(" Reduced 64-bit key (the signal is a few nanoseconds per operation).\n");
    bits_hex("secret d", &k.d);
    printf(" The attacker times decryptions of 5 000 chosen ciphertexts:\n");
    timing_ctx leaky = { &k, RSA_DEC_PLAIN };
    int r = -1;
    for (int attempt = 0; attempt < 3 && r != 1; attempt++)
        r = atk_timing(&d, &pub, timing_oracle, &leaky, 5000, bn_bits(&k.d), &st);
    printf("   attack on plain decryption: %s, %.2f s\n",
           r == 1 ? "d RECOVERED bit by bit" : "failed (noisy machine; try again)", st.seconds);
    if (r == 1)
        bits_hex("recovered d", &d);
    verdict(r == 1 && bn_cmp(&d, &k.d) == 0, "BROKEN: private key recovered from timings alone",
            "attack did not succeed this run (timing is machine-dependent)");

    printf("\n Same attack against the constant-time Montgomery ladder:\n");
    timing_ctx ladder = { &k, RSA_DEC_LADDER };
    r = atk_timing(&d, &pub, timing_oracle, &ladder, 2000, bn_bits(&k.d), &st);
    int wrong = 0;
    for (size_t i = 0; i < bn_bits(&k.d); i++)
        wrong += bn_test_bit(&d, i) != bn_test_bit(&k.d, i);
    printf("   attack: %s (%d of %zu bits wrong, about what guessing gives)\n",
           r == 1 ? "d recovered" : "failed", wrong, bn_bits(&k.d));
    verdict(r != 1 || bn_cmp(&d, &k.d) != 0, "SAFE: timings no longer reveal d",
            "unexpected: ladder leaked d");
}

static void demo_keycheck(void)
{
    header("8. Weak-key checker (prevention)",
           "any of the weak settings above",
           "audit every key before use");
    char report[512];
    struct { const char *name; rsa_keygen_cfg cfg; } cases[] = {
        { "small d (Wiener)", { .bits = 512, .weak_small_d = 1 } },
        { "close p, q (Fermat)", { .bits = 512, .e = 65537, .weak_close_pq = 1 } },
        { "smooth p-1 (Pollard)", { .bits = 512, .e = 65537, .weak_smooth_pm1 = 1, .smooth_bound = 100000 } },
        { "e = 3 (Hastad)", { .bits = 512, .e = 3 } },
        { "hardened 2048-bit", { .bits = 2048, .e = 65537, .hardened = 1 } },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        rsa_priv k;
        if (keygen_or_die(&k, cases[i].cfg, cases[i].name))
            return;
        unsigned flags = rsa_key_check(&k, report, sizeof report);
        printf("\n %s key -> flags 0x%02x\n", cases[i].name, flags);
        /* indent the checker's report */
        char *line = strtok(report, "\n");
        while (line) {
            printf("     %s\n", line);
            line = strtok(NULL, "\n");
        }
        if ((i < 4 && flags == 0) || (i == 4 && flags != 0))
            failures++;
    }
}

/* ------------------------------------------------------------------ */

typedef struct { const char *name; void (*run)(void); } section;

static const section sections[] = {
    { "wiener", demo_wiener }, { "fermat", demo_fermat }, { "pollard", demo_pollard },
    { "rho", demo_rho },       { "hastad", demo_hastad }, { "common", demo_common },
    { "timing", demo_timing }, { "keycheck", demo_keycheck },
};
#define NSECTIONS (sizeof sections / sizeof sections[0])

int main(int argc, char **argv)
{
    int chosen[NSECTIONS] = {0}, any = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--pause") == 0) {
            pause_between = 1;
            continue;
        }
        size_t j;
        for (j = 0; j < NSECTIONS; j++)
            if (strcmp(argv[i], sections[j].name) == 0) {
                chosen[j] = 1;
                any = 1;
                break;
            }
        if (j == NSECTIONS) {
            fprintf(stderr, "unknown section '%s'. Sections:", argv[i]);
            for (j = 0; j < NSECTIONS; j++)
                fprintf(stderr, " %s", sections[j].name);
            fprintf(stderr, "\n");
            return 2;
        }
    }

    printf("RSA from first principles: attacks on weak parameters and their countermeasures\n");
    printf("Every key below is generated live by our own C code; no crypto libraries are used.\n");
    printf("Secret message: \"%s\"\n", SECRET);

    double t0 = now_seconds();
    int first = 1;
    for (size_t j = 0; j < NSECTIONS; j++) {
        if (any && !chosen[j])
            continue;
        if (!first)
            wait_enter();
        first = 0;
        sections[j].run();
    }

    printf("\n==============================================================\n");
    printf(" Done in %.1f s. %s\n", now_seconds() - t0,
           failures ? "Some results were unexpected (see above)." : "Every result was as expected.");
    printf("==============================================================\n");
    return failures ? 1 : 0;
}
