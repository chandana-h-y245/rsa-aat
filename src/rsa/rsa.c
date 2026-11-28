/* rsa.c — OWNER: Kushal Kn
 * STUB: replace each body. Keep signatures identical to include/rsa.h. */
#include "rsa.h"

int rsa_encrypt_raw(bn_t *c, const bn_t *m, const rsa_pub *pub)
{
    (void)c;
    (void)m;
    (void)pub;
    return -1; /* TODO: not implemented */
}

int rsa_decrypt_raw(bn_t *m, const bn_t *c, const rsa_priv *key, rsa_dec_mode mode)
{
    (void)m;
    (void)c;
    (void)key;
    (void)mode;
    return -1; /* TODO: not implemented */
}

int rsa_pad(bn_t *out, const uint8_t *msg, size_t len, size_t mod_bytes)
{
    (void)out;
    (void)msg;
    (void)len;
    (void)mod_bytes;
    return -1; /* TODO: not implemented */
}

int rsa_unpad(uint8_t *msg, size_t *len, size_t cap, const bn_t *in, size_t mod_bytes)
{
    (void)msg;
    (void)len;
    (void)cap;
    (void)in;
    (void)mod_bytes;
    return -1; /* TODO: not implemented */
}

