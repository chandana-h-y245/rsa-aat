/* rsa.c — OWNER: Kushal Kn
 * RSA encryption, decryption, and randomized padding. */
#include "rsa.h"

#include <stdio.h>
#include <string.h>

/* Zero a stack buffer before returning. */
static void scrub_bytes(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = 0;
}

/* Fill buf with len nonzero random bytes from /dev/urandom. 0 ok, -1 on failure. */
static int fill_nonzero_urandom(uint8_t *buf, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return -1;
    setvbuf(f, NULL, _IONBF, 0); /* avoid reading ahead more entropy than needed */

    size_t pos = 0;
    uint8_t tmp[64] = {0};
    while (pos < len) {
        size_t want = len - pos;
        if (want > sizeof tmp)
            want = sizeof tmp;
        size_t got = fread(tmp, 1, want, f);
        if (got == 0) {
            scrub_bytes(tmp, sizeof tmp);
            fclose(f);
            return -1;
        }
        for (size_t i = 0; i < got; i++) {
            if (tmp[i] != 0)
                buf[pos++] = tmp[i];
        }
    }

    scrub_bytes(tmp, sizeof tmp);
    fclose(f);
    return 0;
}

int rsa_encrypt_raw(bn_t *c, const bn_t *m, const rsa_pub *pub)
{
    if (!c || !m || !pub || bn_is_zero(&pub->n))
        return -1;
    if (bn_cmp(m, &pub->n) >= 0)
        return -1;

    bn_modexp(c, m, &pub->e, &pub->n);
    return 0;
}

/* Garner's CRT decryption:
 *   m1 = c^dp mod p, m2 = c^dq mod q
 *   h  = qinv * (m1 - m2) mod p
 *   m  = m2 + h * q
 * Safe when m aliases c. */
static int decrypt_crt(bn_t *m, const bn_t *c, const rsa_priv *key)
{
    if (bn_is_zero(&key->p) || bn_is_zero(&key->q))
        return -1;

    bn_t m1, m2, t, diff, h;
    bn_modexp(&m1, c, &key->dp, &key->p);
    bn_modexp(&m2, c, &key->dq, &key->q);

    /* (m1 - m2) mod p without underflowing bn_sub */
    bn_mod(&t, &m2, &key->p);
    if (bn_cmp(&m1, &t) >= 0) {
        bn_sub(&diff, &m1, &t);
    } else {
        bn_sub(&t, &key->p, &t);
        bn_add(&diff, &m1, &t);
    }

    bn_mul(&t, &key->qinv, &diff);
    bn_mod(&h, &t, &key->p);

    bn_mul(&t, &h, &key->q);
    bn_add(m, &m2, &t);
    return 0;
}

/* Base-blinded constant-time Montgomery ladder decryption:
 *   pick r in [2, n) with gcd(r, n) = 1
 *   c' = c * r^e mod n
 *   m' = (c')^d mod n  (constant-time ladder over modulus bit length)
 *   m  = m' * r^-1 mod n
 * Safe when m aliases c. */
static int decrypt_ladder_blind(bn_t *m, const bn_t *c, const rsa_priv *key)
{
    bn_mont_ctx ctx;
    if (bn_mont_init(&ctx, &key->n) != 0)
        return -1;

    bn_t one, two, r, g, rinv, tmp, c_blind;
    bn_from_u64(&one, 1);
    bn_from_u64(&two, 2);
    if (bn_cmp(&key->n, &two) <= 0)
        return -1;

    do {
        if (bn_rand_range(&r, &two, &key->n) != 0)
            return -1;
        bn_gcd(&g, &r, &key->n);
    } while (bn_cmp(&g, &one) != 0);

    if (bn_modinv(&rinv, &r, &key->n) != 0)
        return -1;

    bn_modexp(&tmp, &r, &key->e, &key->n);     /* r^e mod n */
    bn_mul(&tmp, c, &tmp);
    bn_mod(&c_blind, &tmp, &key->n);            /* c * r^e mod n */

    bn_modexp_ladder(&tmp, &c_blind, &key->d, bn_bits(&key->n), &ctx);

    bn_mul(&tmp, &tmp, &rinv);
    bn_mod(m, &tmp, &key->n);
    return 0;
}

int rsa_decrypt_raw(bn_t *m, const bn_t *c, const rsa_priv *key, rsa_dec_mode mode)
{
    if (!m || !c || !key || bn_is_zero(&key->n))
        return -1;
    if (bn_cmp(c, &key->n) >= 0)
        return -1;

    switch (mode) {
    case RSA_DEC_PLAIN:
        bn_modexp(m, c, &key->d, &key->n);
        return 0;
    case RSA_DEC_CRT:
        return decrypt_crt(m, c, key);
    case RSA_DEC_CRT_VERIFY: {
        bn_t cand, check;
        if (decrypt_crt(&cand, c, key) != 0)
            return -1;
        bn_modexp(&check, &cand, &key->e, &key->n);
        if (bn_cmp(&check, c) != 0)
            return -1;
        bn_copy(m, &cand);
        return 0;
    }
    case RSA_DEC_LADDER: {
        bn_mont_ctx ctx;
        if (bn_mont_init(&ctx, &key->n) != 0)
            return -1;
        bn_modexp_ladder(m, c, &key->d, bn_bits(&key->n), &ctx);
        return 0;
    }
    case RSA_DEC_LADDER_BLIND:
        return decrypt_ladder_blind(m, c, key);
    default:
        return -1;
    }
}

int rsa_pad(bn_t *out, const uint8_t *msg, size_t len, size_t mod_bytes)
{
    if (!out || mod_bytes < 11 || mod_bytes > (size_t)BN_MAX_LIMBS * 4)
        return -1;
    if (len > mod_bytes - 11 || (len > 0 && !msg))
        return -1;

    size_t ps_len = mod_bytes - len - 3;
    uint8_t em[BN_MAX_LIMBS * 4] = {0};

    em[0] = 0x00;
    em[1] = 0x02;
    if (fill_nonzero_urandom(em + 2, ps_len) != 0) {
        scrub_bytes(em, mod_bytes);
        return -1;
    }
    em[2 + ps_len] = 0x00;
    if (len > 0)
        memcpy(em + 3 + ps_len, msg, len);

    bn_from_bytes(out, em, mod_bytes);

    scrub_bytes(em, mod_bytes);
    return 0;
}

int rsa_unpad(uint8_t *msg, size_t *len, size_t cap, const bn_t *in, size_t mod_bytes)
{
    if (!len || !in || mod_bytes < 11 || mod_bytes > (size_t)BN_MAX_LIMBS * 4)
        return -1;

    uint8_t em[BN_MAX_LIMBS * 4] = {0};
    if (bn_to_bytes(in, em, mod_bytes) != 0)
        return -1;

    int bad = 0;
    bad |= (em[0] != 0x00);
    bad |= (em[1] != 0x02);

    /* Scan for the first 0x00 separator after at least 8 nonzero PS bytes. */
    size_t sep = 0;
    int found = 0;
    for (size_t i = 2; i < mod_bytes; i++) {
        if (!found && em[i] == 0x00) {
            sep = i;
            found = 1;
        }
    }
    bad |= (!found || sep < (size_t)10);

    size_t mlen = found ? (mod_bytes - sep - 1) : 0;
    bad |= (mlen > cap);
    bad |= (mlen > 0 && !msg);

    if (bad) {
        scrub_bytes(em, mod_bytes);
        return -1;
    }

    if (mlen > 0)
        memcpy(msg, em + sep + 1, mlen);
    *len = mlen;

    scrub_bytes(em, mod_bytes);
    return 0;
}

