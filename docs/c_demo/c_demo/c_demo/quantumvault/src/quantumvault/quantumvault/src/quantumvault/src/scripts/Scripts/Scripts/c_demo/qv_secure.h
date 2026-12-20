#ifndef QV_SECURE_H
#define QV_SECURE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- memory protection ---- */
int  qv_lock_memory(void *p, size_t len);     /* mlock: 0 on success, -1 on failure */
void qv_unlock_memory(void *p, size_t len);   /* munlock */
void qv_wipe(void *p, size_t len);            /* explicit_bzero: never optimised away */
int  qv_disable_core_dumps(void);             /* RLIMIT_CORE = 0 */

/* ---- master password ---- */
/* Reads a line from the terminal without echo (or from stdin if it is not a
   terminal). Returns the number of bytes read, or -1 on error / too long. */
int qv_read_password(const char *prompt, uint8_t *buf, size_t cap);

/* Bytes added to a secret by qv_key_wrap (magic + salt + nonce + tag). */
size_t qv_wrap_overhead(void);

/* Protect a secret key with a password: scrypt -> AES-256-GCM. */
int qv_key_wrap(const uint8_t *secret, size_t len,
                const uint8_t *pw, size_t pw_len,
                uint8_t *out, size_t out_cap, size_t *out_len);
int qv_key_unwrap(const uint8_t *blob, size_t blob_len,
                  const uint8_t *pw, size_t pw_len,
                  uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif
#endif
