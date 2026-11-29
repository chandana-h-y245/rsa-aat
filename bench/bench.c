/* bench.c — performance cost of each countermeasure. OWNER: Yashas G S
 * (written on Yashas's behalf while he was unavailable; see the PR).
 *
 * Measures, for 512-, 1024- and 2048-bit keys:
 *   - key generation time: normal vs hardened keys;
 *   - decryption time for each mode (plain, CRT, CRT + verify, Montgomery
 *     ladder, ladder + blinding), and its cost relative to plain decryption.
 * Every decryption is checked against the original message.
 *
 * Output is a Markdown table, ready to paste into the report.
 * Build and run:   make bench            (full run, about 10 s)
 *                  ./build/bench --quick  (fewer repetitions, about 3 s)
 * Timings vary between runs and machines: for the report, run it on the
 * presentation laptop with nothing else running, and keep the full run.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "rsa.h"

static double now_seconds(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

/* Mean milliseconds per key generation over `reps` keys. */
static double time_keygen(size_t bits, int hardened, int reps)
{
    rsa_keygen_cfg cfg = { .bits = bits, .e = 65537, .hardened = hardened };
    rsa_priv k;
    double t0 = now_seconds();
    for (int i = 0; i < reps; i++)
        if (rsa_keygen(&k, &cfg) != 0)
            return -1.0;
    return (now_seconds() - t0) * 1000.0 / reps;
}

static const char *mode_name[] = {
    "plain (square-and-multiply)", "CRT", "CRT + verify", "Montgomery ladder", "ladder + blinding"
};

int main(int argc, char **argv)
{
    int quick = argc > 1 && strcmp(argv[1], "--quick") == 0;
    const size_t sizes[] = { 512, 1024, 2048 };
    const int keygen_reps[] = { 10, 5, 3 };
    const int dec_reps[] = { 200, 60, 15 };
    int errors = 0;

    printf("## RSA benchmarks%s\n\n", quick ? " (quick run)" : "");
    printf("Mean time per operation on this machine. Decryption cost is relative to plain.\n\n");

    printf("### Key generation (ms)\n\n");
    printf("| Key size | Normal | Hardened | Hardened / normal |\n|---|---|---|---|\n");
    for (int s = 0; s < 3; s++) {
        int reps = quick ? 1 : keygen_reps[s];
        double tn = time_keygen(sizes[s], 0, reps);
        double th = time_keygen(sizes[s], 1, reps);
        if (tn < 0 || th < 0) {
            printf("| %zu | keygen failed | | |\n", sizes[s]);
            errors++;
            continue;
        }
        printf("| %zu | %.1f | %.1f | %.2f× |\n", sizes[s], tn, th, th / tn);
        fflush(stdout);
    }

    printf("\n### Decryption (ms per decryption)\n\n");
    printf("| Mode | 512-bit | 1024-bit | 2048-bit |\n|---|---|---|---|\n");
    double ms[5][3];
    for (int s = 0; s < 3; s++) {
        rsa_keygen_cfg cfg = { .bits = sizes[s], .e = 65537, .hardened = 1 };
        rsa_priv k;
        rsa_pub pub;
        if (rsa_keygen(&k, &cfg) != 0) {
            fprintf(stderr, "keygen failed for %zu bits\n", sizes[s]);
            return 1;
        }
        rsa_pub_from_priv(&pub, &k);
        int reps = quick ? 3 : dec_reps[s];
        bn_t m, c, out, zero;
        bn_zero(&zero);
        for (int mode = 0; mode < 5; mode++) {
            double total = 0.0;
            for (int i = 0; i < reps; i++) {
                bn_rand_range(&m, &zero, &k.n);
                rsa_encrypt_raw(&c, &m, &pub);
                double t0 = now_seconds();
                int r = rsa_decrypt_raw(&out, &c, &k, (rsa_dec_mode)mode);
                total += now_seconds() - t0;
                if (r != 0 || bn_cmp(&out, &m) != 0)
                    errors++;
            }
            ms[mode][s] = total * 1000.0 / reps;
        }
    }
    for (int mode = 0; mode < 5; mode++) {
        printf("| %s |", mode_name[mode]);
        for (int s = 0; s < 3; s++)
            printf(" %.3f (%.2f×) |", ms[mode][s], ms[mode][s] / ms[0][s]);
        printf("\n");
    }

    printf("\nPlain is the timing-attack target. CRT is the usual speed-up; CRT + verify adds the\n"
           "fault-attack check; the ladder (and blinding) are the timing-attack countermeasures.\n");
    if (errors) {
        printf("\n**%d operations failed or decrypted incorrectly.**\n", errors);
        return 1;
    }
    printf("\nAll decryptions verified correct.\n");
    return 0;
}
