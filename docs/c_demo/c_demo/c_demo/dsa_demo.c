#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include "qv_sign.h"

static void hex(const char *label, const uint8_t *b, size_t n)
{
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("...\n");
}

int main(void)
{
    size_t pkl = qv_sig_pk_len(), skl = qv_sig_sk_len(), sl = qv_sig_len();
    if (pkl == 0) {
        fprintf(stderr, "ML-DSA-65 not enabled in this liboqs build\n");
        return 1;
    }
    printf("Algorithm : ML-DSA-65 (CRYSTALS-Dilithium)\n");
    printf("pk=%zu sk=%zu signature=%zu bytes\n", pkl, skl, sl);

    uint8_t *pk = malloc(pkl), *sk = malloc(skl), *sig = malloc(sl);
    if (!pk || !sk || !sig) return 1;
    if (qv_sig_keypair(pk, sk) != 0) { fprintf(stderr, "keygen failed\n"); return 1; }

    const char *msg = "Project Phoenix blueprint - TOP SECRET";
    size_t mlen = strlen(msg), siglen = 0;
    if (qv_sign(sk, (const uint8_t *)msg, mlen, sig, sl, &siglen) != 0) {
        fprintf(stderr, "sign failed\n");
        return 1;
    }
    printf("Message   : %s\n", msg);
    printf("Signature : %zu bytes\n", siglen);
    hex("Sig bytes : ", sig, 16);

    printf("Verify original message : %s\n",
           qv_verify(pk, (const uint8_t *)msg, mlen, sig, siglen) == 0 ? "VALID" : "INVALID (BAD)");

    char bad[128];
    memcpy(bad, msg, mlen + 1);
    bad[0] ^= 0x01;
    printf("Verify tampered message : %s\n",
           qv_verify(pk, (const uint8_t *)bad, mlen, sig, siglen) == 0 ? "ACCEPTED (BAD)" : "REJECTED (good)");

    sig[0] ^= 0x01;
    printf("Verify tampered signature: %s\n",
           qv_verify(pk, (const uint8_t *)msg, mlen, sig, siglen) == 0 ? "ACCEPTED (BAD)" : "REJECTED (good)");

    OQS_MEM_cleanse(sk, skl);
    free(pk); free(sk); free(sig);
    return 0;
}
