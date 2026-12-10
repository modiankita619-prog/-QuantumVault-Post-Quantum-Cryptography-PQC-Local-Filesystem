#ifndef QV_SIGN_H
#define QV_SIGN_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ML-DSA-65 (standardized CRYSTALS-Dilithium) via liboqs. */
size_t qv_sig_pk_len(void);
size_t qv_sig_sk_len(void);
size_t qv_sig_len(void);     /* signature length in bytes (fixed) */

int qv_sig_keypair(uint8_t *pk, uint8_t *sk);
int qv_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
            uint8_t *sig, size_t sig_cap, size_t *sig_len);
/* returns 0 if the signature is valid, -1 otherwise */
int qv_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
              const uint8_t *sig, size_t sig_len);

#ifdef __cplusplus
}
#endif
#endif
