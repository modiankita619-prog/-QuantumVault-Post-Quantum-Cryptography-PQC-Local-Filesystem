#define _DEFAULT_SOURCE
#include "qv_secure.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <termios.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* Protected key file layout:
   "QVK1" | salt (16) | nonce (12) | GCM tag (16) | encrypted secret
   Key = scrypt(password, salt, N=32768, r=8, p=1) -> 32 bytes (about 32 MiB of RAM).
   The magic and salt are authenticated as additional data. */
#define WRAP_MAGIC   "QVK1"
#define MAGIC_LEN    4
#define SALT_LEN     16
#define NONCE_LEN    12
#define TAG_LEN      16
#define HDR_LEN      (MAGIC_LEN + SALT_LEN + NONCE_LEN + TAG_LEN)
#define AAD_LEN      (MAGIC_LEN + SALT_LEN)
#define SCRYPT_N     32768ULL
#define SCRYPT_R     8ULL
#define SCRYPT_P     1ULL
#define SCRYPT_MAXMEM (128ULL * 1024ULL * 1024ULL)

/* ---------------- memory protection ---------------- */

int qv_lock_memory(void *p, size_t len)
{
    if (len == 0) return 0;
    return mlock(p, len) == 0 ? 0 : -1;
}

void qv_unlock_memory(void *p, size_t len)
{
    if (len == 0) return;
    munlock(p, len);
}

void qv_wipe(void *p, size_t len)
{
    if (len == 0) return;
    explicit_bzero(p, len);
}

int qv_disable_core_dumps(void)
{
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    return setrlimit(RLIMIT_CORE, &rl) == 0 ? 0 : -1;
}

/* ---------------- password input ---------------- */

int qv_read_password(const char *prompt, uint8_t *buf, size_t cap)
{
    struct termios oldt, newt;
    int tty = isatty(STDIN_FILENO);
    size_t n = 0;
    int overflow = 0;
    char ch;

    if (cap < 2) return -1;
    if (tty) {
        fputs(prompt, stderr);
        fflush(stderr);
        if (tcgetattr(STDIN_FILENO, &oldt) != 0) return -1;
        newt = oldt;
        newt.c_lflag &= ~(tcflag_t)ECHO;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt) != 0) return -1;
    }
    /* read(2) byte by byte: no stdio buffer keeps a copy of the password */
    for (;;) {
        ssize_t r = read(STDIN_FILENO, &ch, 1);
        if (r <= 0 || ch == '\n') break;
        if (ch == '\r') continue;
        if (n < cap - 1) buf[n++] = (uint8_t)ch;
        else overflow = 1;
    }
    ch = 0;
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);
        fputc('\n', stderr);
    }
    if (overflow) {
        explicit_bzero(buf, cap);
        return -1;
    }
    return (int)n;
}

/* ---------------- key wrapping ---------------- */

static int derive(const uint8_t *pw, size_t pw_len, const uint8_t *salt, uint8_t key[32])
{
    return EVP_PBE_scrypt((const char *)pw, pw_len, salt, SALT_LEN,
                          SCRYPT_N, SCRYPT_R, SCRYPT_P, SCRYPT_MAXMEM,
                          key, 32) == 1 ? 0 : -1;
}

size_t qv_wrap_overhead(void) { return HDR_LEN; }

int qv_key_wrap(const uint8_t *secret, size_t len,
                const uint8_t *pw, size_t pw_len,
                uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t key[32];
    EVP_CIPHER_CTX *c = NULL;
    uint8_t *salt, *nonce, *tag, *ct;
    int l = 0, rc = -1;
    size_t need = HDR_LEN + len;

    if (pw_len == 0 || len > (size_t)INT_MAX || out_cap < need) return -1;

    memcpy(out, WRAP_MAGIC, MAGIC_LEN);
    salt  = out + MAGIC_LEN;
    nonce = salt + SALT_LEN;
    tag   = nonce + NONCE_LEN;
    ct    = tag + TAG_LEN;

    if (RAND_bytes(salt, SALT_LEN) != 1) goto end;
    if (RAND_bytes(nonce, NONCE_LEN) != 1) goto end;
    if (derive(pw, pw_len, salt, key) != 0) goto end;

    c = EVP_CIPHER_CTX_new();
    if (!c) goto end;
    if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto end;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1) goto end;
    if (EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) != 1) goto end;
    if (EVP_EncryptUpdate(c, NULL, &l, out, AAD_LEN) != 1) goto end;      /* AAD */
    if (len > 0 && EVP_EncryptUpdate(c, ct, &l, secret, (int)len) != 1) goto end;
    if (EVP_EncryptFinal_ex(c, ct + len, &l) != 1) goto end;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) goto end;

    *out_len = need;
    rc = 0;
end:
    if (c) EVP_CIPHER_CTX_free(c);
    explicit_bzero(key, sizeof key);
    return rc;
}

int qv_key_unwrap(const uint8_t *blob, size_t blob_len,
                  const uint8_t *pw, size_t pw_len,
                  uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t key[32];
    EVP_CIPHER_CTX *c = NULL;
    const uint8_t *salt, *nonce, *tag, *ct;
    int l = 0, rc = -1;
    size_t len;

    if (pw_len == 0 || blob_len < HDR_LEN || memcmp(blob, WRAP_MAGIC, MAGIC_LEN) != 0) return -1;
    len = blob_len - HDR_LEN;
    if (len > (size_t)INT_MAX || out_cap < len) return -1;

    salt  = blob + MAGIC_LEN;
    nonce = salt + SALT_LEN;
    tag   = nonce + NONCE_LEN;
    ct    = tag + TAG_LEN;

    if (derive(pw, pw_len, salt, key) != 0) goto end;

    c = EVP_CIPHER_CTX_new();
    if (!c) goto end;
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto end;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1) goto end;
    if (EVP_DecryptInit_ex(c, NULL, NULL, key, nonce) != 1) goto end;
    if (EVP_DecryptUpdate(c, NULL, &l, blob, AAD_LEN) != 1) goto end;     /* AAD */
    if (len > 0 && EVP_DecryptUpdate(c, out, &l, ct, (int)len) != 1) goto end;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1) goto end;
    if (EVP_DecryptFinal_ex(c, out + len, &l) <= 0) goto end;             /* wrong password / tampered */

    *out_len = len;
    rc = 0;
end:
    if (rc != 0) explicit_bzero(out, len);
    if (c) EVP_CIPHER_CTX_free(c);
    explicit_bzero(key, sizeof key);
    return rc;
}
