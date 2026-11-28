/* rsa.h — key generation, encryption/decryption, padding, key checking
 * OWNERS: keygen -> Chandana H Y | encrypt/decrypt/padding -> Kushal Kn | key checker -> Prathvin
 * FROZEN INTERFACE: do not change signatures without telling the whole team.
 */
#ifndef RSA_H
#define RSA_H

#include "bignum.h"

typedef struct { bn_t n, e; } rsa_pub;

typedef struct {
    bn_t n, e, d;
    bn_t p, q;
    bn_t dp, dq, qinv;   /* CRT parameters */
    size_t bits;
} rsa_priv;

/* ---- key generation (Chandana) ----
 * Each weakness flag deliberately produces a key vulnerable to one attack.
 * hardened = 1 rejects/avoids every weakness regardless of the flags.   */
typedef struct {
    size_t   bits;          /* modulus size: 256 .. 2048 */
    uint64_t e;             /* public exponent; 0 = derive from small d */
    int      weak_small_d;  /* d < N^(1/4)/3              -> Wiener     */
    int      weak_close_pq; /* |p - q| tiny                -> Fermat     */
    int      weak_smooth_pm1; /* p-1 is B-smooth          -> Pollard p-1 */
    uint32_t smooth_bound;  /* B for weak_smooth_pm1                   */
    int      hardened;
} rsa_keygen_cfg;

int  rsa_is_probable_prime(const bn_t *n, int rounds);   /* Miller-Rabin */
int  rsa_keygen(rsa_priv *key, const rsa_keygen_cfg *cfg);
/* Build a key that shares modulus N with `base` but uses a different e (common-modulus demo). */
int  rsa_keygen_shared_modulus(rsa_priv *key, const rsa_priv *base, uint64_t e);
void rsa_pub_from_priv(rsa_pub *pub, const rsa_priv *key);

/* ---- encryption / decryption (Kushal) ---- */
typedef enum {
    RSA_DEC_PLAIN = 0,       /* c^d mod n, square-and-multiply (leaky)     */
    RSA_DEC_CRT,             /* CRT, ~4x faster                            */
    RSA_DEC_CRT_VERIFY,      /* CRT + re-encrypt check (Bellcore defence)  */
    RSA_DEC_LADDER,          /* constant-time Montgomery ladder            */
    RSA_DEC_LADDER_BLIND     /* ladder + base blinding                     */
} rsa_dec_mode;

int rsa_encrypt_raw(bn_t *c, const bn_t *m, const rsa_pub *pub);          /* -1 if m >= n */
int rsa_decrypt_raw(bn_t *m, const bn_t *c, const rsa_priv *key, rsa_dec_mode mode);

/* Simplified randomized padding: 0x00 0x02 <random nonzero> 0x00 <msg> */
int rsa_pad(bn_t *out, const uint8_t *msg, size_t len, size_t mod_bytes);
int rsa_unpad(uint8_t *msg, size_t *len, size_t cap, const bn_t *in, size_t mod_bytes);

/* ---- weak-key checker (Prathvin) ----
 * Returns a bitmask of detected weaknesses and writes a human-readable report. */
#define RSA_WEAK_SMALL_N     (1u << 0)
#define RSA_WEAK_SMALL_D     (1u << 1)
#define RSA_WEAK_CLOSE_PQ    (1u << 2)
#define RSA_WEAK_SMOOTH_PM1  (1u << 3)
#define RSA_WEAK_SMALL_E     (1u << 4)
unsigned rsa_key_check(const rsa_priv *key, char *report, size_t cap);

#endif
