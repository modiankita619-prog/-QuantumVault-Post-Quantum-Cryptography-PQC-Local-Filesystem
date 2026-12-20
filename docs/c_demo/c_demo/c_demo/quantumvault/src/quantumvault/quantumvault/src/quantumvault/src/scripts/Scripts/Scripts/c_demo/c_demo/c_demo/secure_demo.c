#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qv_secure.h"

static void hex(const char *label, const uint8_t *b, size_t n)
{
    printf("%s", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("...\n");
}

int main(void)
{
    const uint8_t pw[]  = "correct horse battery";
    const uint8_t bad[] = "wrong password 123";
    uint8_t secret[32], out[32], blob[128];
    size_t ov = qv_wrap_overhead(), bloblen = 0, outlen = 0;

    for (size_t i = 0; i < sizeof secret; i++) secret[i] = (uint8_t)(i * 7 + 1);

    printf("== Master-password protection of a secret key (scrypt + AES-256-GCM)\n");
    hex("Secret key (demo)        : ", secret, 8);
    if (qv_key_wrap(secret, sizeof secret, pw, sizeof pw - 1, blob, sizeof blob, &bloblen) != 0) {
        fprintf(stderr, "wrap failed\n");
        return 1;
    }
    printf("Protected blob           : %zu bytes (%zu secret + %zu overhead)\n", bloblen, sizeof secret, ov);
    hex("Blob bytes               : ", blob, 16);

    memset(out, 0, sizeof out);
    printf("Unlock, correct password : %s\n",
           (qv_key_unwrap(blob, bloblen, pw, sizeof pw - 1, out, sizeof out, &outlen) == 0 &&
            outlen == sizeof secret && memcmp(out, secret, sizeof secret) == 0)
               ? "OK, secret matches" : "FAILED (BAD)");

    printf("Unlock, wrong password   : %s\n",
           qv_key_unwrap(blob, bloblen, bad, sizeof bad - 1, out, sizeof out, &outlen) != 0
               ? "REJECTED (good)" : "ACCEPTED (BAD)");

    blob[bloblen - 1] ^= 0x01;
    printf("Unlock, tampered blob    : %s\n",
           qv_key_unwrap(blob, bloblen, pw, sizeof pw - 1, out, sizeof out, &outlen) != 0
               ? "REJECTED (good)" : "ACCEPTED (BAD)");

    printf("\n== Memory protection\n");
    uint8_t *buf = aligned_alloc(4096, 4096);
    if (!buf) return 1;
    memset(buf, 0xAA, 4096);
    int locked = (qv_lock_memory(buf, 4096) == 0);
    printf("mlock of a 4096-byte key buffer : %s\n",
           locked ? "OK (cannot be swapped to disk)" : "FAILED (raise the limit with: ulimit -l)");
    qv_wipe(buf, 4096);
    int zero = 1;
    for (size_t i = 0; i < 4096; i++) if (buf[i] != 0) zero = 0;
    printf("After explicit_bzero, buffer all zero : %s\n", zero ? "YES" : "NO (BAD)");
    if (locked) qv_unlock_memory(buf, 4096);
    free(buf);

    printf("Core dumps disabled : %s\n", qv_disable_core_dumps() == 0 ? "YES" : "NO");
    qv_wipe(out, sizeof out);
    qv_wipe(secret, sizeof secret);
    return 0;
}
