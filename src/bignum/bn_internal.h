/* bn_internal.h — private helpers shared inside src/bignum/ only.
 * OWNER: Yashas G S. Not part of the frozen public interface (include/bignum.h).
 */
#ifndef BN_INTERNAL_H
#define BN_INTERNAL_H

#include "bignum.h"

/* out = a*b*R^-1 mod m on zero-padded s-limb vectors (a, b < m), using a
 * BRANCHING final subtraction. INTENTIONALLY LEAKY: the "extra reduction"
 * is what the timing attack in src/attacks/timing.c measures. Returns 1 if
 * the extra reduction happened. Defined in montgomery.c. */
int bn_mont_mul_leaky_raw(uint32_t *out, const uint32_t *a, const uint32_t *b,
                          const uint32_t *m, size_t s, uint32_t minv);

#endif
