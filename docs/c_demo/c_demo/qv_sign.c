#include "qv_sign.h"
#include <oqs/oqs.h>

#define SIG_ALG OQS_SIG_alg_ml_dsa_65

static size_t sig_field(int which)
{
    OQS_SIG *s = OQS_SIG_new(SIG_ALG);
    size_t v = 0;
    if (!s) return 0;
    if (which == 0) v = s->length_public_key;
    if (which == 1) v = s->length_secret_key;
    if (which == 2) v = s->length_signature;
    OQS_SIG_free(s);
    return v;
}

size_t qv_sig_pk_len(void) { return sig_field(0); }
size_t qv_sig_sk_len(void) { return sig_field(1); }
size_t qv_sig_len(void)    { return sig_field(2); }

int qv_sig_keypair(uint8_t *pk, uint8_t *sk)
{
    OQS_SIG *s = OQS_SIG_new(SIG_ALG);
    int rc;
    if (!s) return -1;
    rc = (OQS_SIG_keypair(s, pk, sk) == OQS_SUCCESS) ? 0 : -1;
    OQS_SIG_free(s);
    return rc;
}

int qv_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
            uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    OQS_SIG *s = OQS_SIG_new(SIG_ALG);
    size_t n = 0;
    int rc = -1;
    if (!s) return -1;
    if (sig_cap >= s->length_signature &&
        OQS_SIG_sign(s, sig, &n, msg, msg_len, sk) == OQS_SUCCESS) {
        *sig_len = n;
        rc = 0;
    }
    OQS_SIG_free(s);
    return rc;
}

int qv_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
              const uint8_t *sig, size_t sig_len)
{
    OQS_SIG *s = OQS_SIG_new(SIG_ALG);
    int rc;
    if (!s) return -1;
    rc = (OQS_SIG_verify(s, msg, msg_len, sig, sig_len, pk) == OQS_SUCCESS) ? 0 : -1;
    OQS_SIG_free(s);
    return rc;
}
