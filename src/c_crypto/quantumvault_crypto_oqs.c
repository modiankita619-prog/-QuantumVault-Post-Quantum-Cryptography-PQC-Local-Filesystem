#define _GNU_SOURCE

#include "quantumvault_crypto.h"

#include <oqs/oqs.h>
#include <oqs/kem.h>
#include <oqs/sig.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define QV_KEM_ALGORITHM OQS_KEM_alg_ml_kem_768
#define QV_SIG_ALGORITHM OQS_SIG_alg_ml_dsa_65

#define QV_KEM_PRIVATE "oqs_private.qvpk"
#define QV_KEM_PUBLIC "oqs_public.bin"
#define QV_SIG_PRIVATE "oqs_mldsa_private.qvpk"
#define QV_SIG_PUBLIC "oqs_mldsa_public.bin"

#define QV_PRIVATE_MAGIC "QVQK"
#define QV_FILE_MAGIC "QVLT"
#define QV_PRIVATE_VERSION 1
#define QV_FILE_VERSION 2

#define QV_KEM_ID 1
#define QV_SIG_ID 2

#define QV_PASSWORD_MAX 1024
#define QV_PBKDF2_ITERATIONS 600000

#define QV_KEY_LEN 32
#define QV_NONCE_LEN 12
#define QV_TAG_LEN 16
#define QV_SALT_LEN 32

#define QV_PRIVATE_HEADER_LEN 58
#define QV_FILE_HEADER_LEN 51

#define QV_EXPECTED_KEM_PUBLIC 1184
#define QV_EXPECTED_KEM_SECRET 2400
#define QV_EXPECTED_KEM_CIPHERTEXT 1088
#define QV_EXPECTED_SHARED_SECRET 32

#define QV_EXPECTED_SIG_PUBLIC 1952
#define QV_EXPECTED_SIG_SECRET 4032
#define QV_EXPECTED_SIGNATURE 3309

static void qv_put_u32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static uint32_t qv_get_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint16_t qv_get_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void *qv_secure_alloc(size_t size, size_t *mapping_len) {
    long page_size = sysconf(_SC_PAGESIZE);
    size_t length;
    void *memory;

    if (!mapping_len || size == 0 || page_size <= 0) return NULL;

    if (size > SIZE_MAX - ((size_t)page_size - 1)) return NULL;

    length = ((size + (size_t)page_size - 1) /
              (size_t)page_size) * (size_t)page_size;

    memory = mmap(NULL, length, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (memory == MAP_FAILED) return NULL;

    if (mlock(memory, length) != 0) {
        munmap(memory, length);
        return NULL;
    }

    *mapping_len = length;
    return memory;
}

static void qv_secure_free(void *memory, size_t mapping_len) {
    if (!memory || mapping_len == 0) return;

    OQS_MEM_cleanse(memory, mapping_len);
    munlock(memory, mapping_len);
    munmap(memory, mapping_len);
}

static int qv_valid_password(const uint8_t *password, size_t length) {
    return password != NULL &&
           length > 0 &&
           length <= QV_PASSWORD_MAX;
}

static int qv_ensure_key_directory(const char *directory) {
    struct stat st;

    if (!directory || directory[0] == '\0') return 0;

    if (mkdir(directory, 0700) != 0 && errno != EEXIST) return 0;

    if (lstat(directory, &st) != 0) return 0;

    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return 0;
    if (st.st_uid != geteuid()) return 0;

    if (chmod(directory, 0700) != 0) return 0;

    return 1;
}

static int qv_build_path(
    char *output,
    size_t output_size,
    const char *directory,
    const char *filename
) {
    int result;

    if (!output || !directory || !filename) return 0;

    result = snprintf(output, output_size, "%s/%s", directory, filename);

    return result >= 0 && (size_t)result < output_size;
}

static int qv_write_new_file(
    const char *path,
    const uint8_t *data,
    size_t length
) {
    int fd;
    size_t offset = 0;

    if (!path || (!data && length != 0)) return 0;

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
              0600);

    if (fd < 0) return 0;

    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);

        if (written < 0 && errno == EINTR) continue;

        if (written <= 0) {
            close(fd);
            unlink(path);
            return 0;
        }

        offset += (size_t)written;
    }

    if (fsync(fd) != 0 || fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(path);
        return 0;
    }

    if (close(fd) != 0) {
        unlink(path);
        return 0;
    }

    return 1;
}

static int qv_read_file(
    const char *path,
    uint8_t **output,
    size_t *output_len,
    size_t maximum,
    int require_private
) {
    int fd;
    struct stat st;
    uint8_t *buffer = NULL;
    size_t offset = 0;

    if (!path || !output || !output_len) return 0;

    *output = NULL;
    *output_len = 0;

    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;

    if (fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() ||
        st.st_size < 0 ||
        (uintmax_t)st.st_size > maximum ||
        (require_private && (st.st_mode & 0077) != 0)) {
        close(fd);
        return 0;
    }

    buffer = OPENSSL_malloc(st.st_size == 0 ? 1 : (size_t)st.st_size);

    if (!buffer) {
        close(fd);
        return 0;
    }

    while (offset < (size_t)st.st_size) {
        ssize_t received = read(fd, buffer + offset,
                                (size_t)st.st_size - offset);

        if (received < 0 && errno == EINTR) continue;

        if (received <= 0) {
            OPENSSL_clear_free(buffer, (size_t)st.st_size);
            close(fd);
            return 0;
        }

        offset += (size_t)received;
    }

    close(fd);

    *output = buffer;
    *output_len = offset;
    return 1;
}

static int qv_derive_password_key(
    const uint8_t *password,
    size_t password_len,
    const uint8_t salt[QV_SALT_LEN],
    uint8_t key[QV_KEY_LEN]
) {
    if (!qv_valid_password(password, password_len)) return 0;

    return PKCS5_PBKDF2_HMAC(
        (const char *)password,
        (int)password_len,
        salt,
        QV_SALT_LEN,
        QV_PBKDF2_ITERATIONS,
        EVP_sha256(),
        QV_KEY_LEN,
        key
    ) == 1;
}

static int qv_derive_file_key(
    const uint8_t shared_secret[QV_EXPECTED_SHARED_SECRET],
    const uint8_t salt[QV_SALT_LEN],
    uint8_t key[QV_KEY_LEN]
) {
    EVP_PKEY_CTX *ctx = NULL;
    size_t key_len = QV_KEY_LEN;
    static const uint8_t info[] = "QuantumVault file encryption v2";
    int ok = 0;

    if (!shared_secret || !salt || !key) return 0;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx) goto cleanup;

    if (EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, QV_SALT_LEN) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(
            ctx, shared_secret, QV_EXPECTED_SHARED_SECRET) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(
            ctx, info, sizeof(info) - 1) <= 0 ||
        EVP_PKEY_derive(ctx, key, &key_len) <= 0 ||
        key_len != QV_KEY_LEN)
        goto cleanup;

    ok = 1;

cleanup:
    EVP_PKEY_CTX_free(ctx);
    if (!ok) OQS_MEM_cleanse(key, QV_KEY_LEN);
    return ok;
}

static int qv_aes_gcm_encrypt(
    const uint8_t key[QV_KEY_LEN],
    const uint8_t nonce[QV_NONCE_LEN],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *ciphertext,
    uint8_t tag[QV_TAG_LEN]
) {
    EVP_CIPHER_CTX *ctx = NULL;
    int length = 0;
    int total = 0;
    int ok = 0;

    if (plaintext_len > INT_MAX || aad_len > INT_MAX) return 0;

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) goto cleanup;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            QV_NONCE_LEN, NULL) != 1)
        goto cleanup;

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto cleanup;

    if (aad_len &&
        EVP_EncryptUpdate(ctx, NULL, &length, aad, (int)aad_len) != 1)
        goto cleanup;

    length = 0;
    if (plaintext_len &&
        EVP_EncryptUpdate(ctx, ciphertext, &length,
                          plaintext, (int)plaintext_len) != 1)
        goto cleanup;

    total = length;

    if (EVP_EncryptFinal_ex(ctx, ciphertext + total, &length) != 1)
        goto cleanup;

    total += length;

    if ((size_t)total != plaintext_len) goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            QV_TAG_LEN, tag) != 1)
        goto cleanup;

    ok = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int qv_aes_gcm_decrypt(
    const uint8_t key[QV_KEY_LEN],
    const uint8_t nonce[QV_NONCE_LEN],
    const uint8_t *aad,
    size_t aad_len,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t tag[QV_TAG_LEN],
    uint8_t *plaintext
) {
    EVP_CIPHER_CTX *ctx = NULL;
    int length = 0;
    int total = 0;
    int ok = 0;

    if (ciphertext_len > INT_MAX || aad_len > INT_MAX) return 0;

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) goto cleanup;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            QV_NONCE_LEN, NULL) != 1)
        goto cleanup;

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto cleanup;

    if (aad_len &&
        EVP_DecryptUpdate(ctx, NULL, &length, aad, (int)aad_len) != 1)
        goto cleanup;

    length = 0;
    if (ciphertext_len &&
        EVP_DecryptUpdate(ctx, plaintext, &length,
                          ciphertext, (int)ciphertext_len) != 1)
        goto cleanup;

    total = length;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            QV_TAG_LEN, (void *)tag) != 1)
        goto cleanup;

    if (EVP_DecryptFinal_ex(ctx, plaintext + total, &length) != 1)
        goto cleanup;

    total += length;

    if ((size_t)total != ciphertext_len) goto cleanup;

    ok = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);

    if (!ok && plaintext && ciphertext_len)
        OQS_MEM_cleanse(plaintext, ciphertext_len);

    return ok;
}

static int qv_encrypt_private_key(
    const char *path,
    uint8_t algorithm_id,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *secret,
    size_t secret_len
) {
    uint8_t header[QV_PRIVATE_HEADER_LEN] = {0};
    uint8_t *envelope = NULL;
    uint8_t *key = NULL;
    size_t key_mapping = 0;
    size_t total_len;
    int ok = 0;

    if (!path || !secret || secret_len == 0 ||
        secret_len > UINT32_MAX ||
        !qv_valid_password(password, password_len))
        return 0;

    if (secret_len > SIZE_MAX - QV_PRIVATE_HEADER_LEN - QV_TAG_LEN)
        return 0;

    total_len = QV_PRIVATE_HEADER_LEN + secret_len + QV_TAG_LEN;

    envelope = OPENSSL_malloc(total_len);
    if (!envelope) goto cleanup;

    key = qv_secure_alloc(QV_KEY_LEN, &key_mapping);
    if (!key) goto cleanup;

    memcpy(header, QV_PRIVATE_MAGIC, 4);
    header[4] = QV_PRIVATE_VERSION;
    header[5] = algorithm_id;
    qv_put_u32(header + 6, QV_PBKDF2_ITERATIONS);

    if (RAND_bytes(header + 10, QV_SALT_LEN) != 1 ||
        RAND_bytes(header + 42, QV_NONCE_LEN) != 1)
        goto cleanup;

    qv_put_u32(header + 54, (uint32_t)secret_len);

    if (!qv_derive_password_key(password, password_len,
                                header + 10, key))
        goto cleanup;

    memcpy(envelope, header, sizeof(header));

    if (!qv_aes_gcm_encrypt(
            key,
            header + 42,
            header,
            sizeof(header),
            secret,
            secret_len,
            envelope + QV_PRIVATE_HEADER_LEN,
            envelope + QV_PRIVATE_HEADER_LEN + secret_len))
        goto cleanup;

    ok = qv_write_new_file(path, envelope, total_len);

cleanup:
    qv_secure_free(key, key_mapping);
    OPENSSL_clear_free(envelope, envelope ? total_len : 0);
    OQS_MEM_cleanse(header, sizeof(header));
    return ok;
}

static int qv_decrypt_private_key(
    const char *path,
    uint8_t expected_algorithm,
    const uint8_t *password,
    size_t password_len,
    size_t expected_secret_len,
    uint8_t **secret_out,
    size_t *secret_mapping
) {
    uint8_t *envelope = NULL;
    uint8_t *secret = NULL;
    uint8_t *key = NULL;
    size_t envelope_len = 0;
    size_t key_mapping = 0;
    uint32_t iterations;
    uint32_t secret_len;
    size_t expected_total;
    int ok = 0;

    if (!secret_out || !secret_mapping ||
        !qv_valid_password(password, password_len))
        return 0;

    *secret_out = NULL;
    *secret_mapping = 0;

    if (!qv_read_file(path, &envelope, &envelope_len,
                      1024 * 1024, 1))
        goto cleanup;

    if (envelope_len < QV_PRIVATE_HEADER_LEN + QV_TAG_LEN)
        goto cleanup;

    if (memcmp(envelope, QV_PRIVATE_MAGIC, 4) != 0 ||
        envelope[4] != QV_PRIVATE_VERSION ||
        envelope[5] != expected_algorithm)
        goto cleanup;

    iterations = qv_get_u32(envelope + 6);
    secret_len = qv_get_u32(envelope + 54);

    if (iterations != QV_PBKDF2_ITERATIONS ||
        secret_len != expected_secret_len)
        goto cleanup;

    expected_total = QV_PRIVATE_HEADER_LEN +
                     (size_t)secret_len + QV_TAG_LEN;

    if (envelope_len != expected_total) goto cleanup;

    key = qv_secure_alloc(QV_KEY_LEN, &key_mapping);
    if (!key) goto cleanup;

    secret = qv_secure_alloc(secret_len, secret_mapping);
    if (!secret) goto cleanup;

    if (!qv_derive_password_key(password, password_len,
                                envelope + 10, key))
        goto cleanup;

    if (!qv_aes_gcm_decrypt(
            key,
            envelope + 42,
            envelope,
            QV_PRIVATE_HEADER_LEN,
            envelope + QV_PRIVATE_HEADER_LEN,
            secret_len,
            envelope + QV_PRIVATE_HEADER_LEN + secret_len,
            secret))
        goto cleanup;

    *secret_out = secret;
    secret = NULL;
    ok = 1;

cleanup:
    qv_secure_free(key, key_mapping);
    if (secret) qv_secure_free(secret, *secret_mapping);
    if (!ok) *secret_mapping = 0;

    OPENSSL_clear_free(envelope, envelope_len);
    return ok;
}


int qv_generate_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
) {
    OQS_KEM *kem = NULL;
    uint8_t *public_key = NULL;
    uint8_t *secret_key = NULL;
    size_t secret_mapping = 0;
    char public_path[PATH_MAX];
    char private_path[PATH_MAX];
    int public_written = 0;
    int ok = 0;

    if (!key_directory || !qv_valid_password(password, password_len))
        return 0;

    if (!qv_ensure_key_directory(key_directory))
        return 0;

    if (!qv_build_path(public_path, sizeof(public_path),
                       key_directory, QV_KEM_PUBLIC) ||
        !qv_build_path(private_path, sizeof(private_path),
                       key_directory, QV_KEM_PRIVATE))
        return 0;

    kem = OQS_KEM_new(QV_KEM_ALGORITHM);
    if (!kem) goto cleanup;

    if (kem->length_public_key != QV_EXPECTED_KEM_PUBLIC ||
        kem->length_secret_key != QV_EXPECTED_KEM_SECRET)
        goto cleanup;

    public_key = OPENSSL_malloc(kem->length_public_key);
    if (!public_key) goto cleanup;

    secret_key = qv_secure_alloc(kem->length_secret_key,
                                 &secret_mapping);
    if (!secret_key) goto cleanup;

    if (OQS_KEM_keypair(kem, public_key, secret_key) != OQS_SUCCESS)
        goto cleanup;

    if (!qv_write_new_file(public_path, public_key,
                           kem->length_public_key))
        goto cleanup;

    public_written = 1;

    if (!qv_encrypt_private_key(
            private_path,
            QV_KEM_ID,
            password,
            password_len,
            secret_key,
            kem->length_secret_key))
        goto cleanup;

    ok = 1;

cleanup:
    if (!ok && public_written)
        unlink(public_path);

    qv_secure_free(secret_key, secret_mapping);
    OPENSSL_free(public_key);
    OQS_KEM_free(kem);
    return ok;
}


int qv_generate_signing_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
) {
    OQS_SIG *sig = NULL;
    uint8_t *public_key = NULL;
    uint8_t *secret_key = NULL;
    size_t secret_mapping = 0;
    char public_path[PATH_MAX];
    char private_path[PATH_MAX];
    int public_written = 0;
    int ok = 0;

    if (!key_directory || !qv_valid_password(password, password_len))
        return 0;

    if (!qv_ensure_key_directory(key_directory))
        return 0;

    if (!qv_build_path(public_path, sizeof(public_path),
                      key_directory, QV_SIG_PUBLIC) ||
        !qv_build_path(private_path, sizeof(private_path),
                       key_directory, QV_SIG_PRIVATE))
        return 0;

    sig = OQS_SIG_new(QV_SIG_ALGORITHM);
    if (!sig) goto cleanup;

    if (sig->length_public_key != QV_EXPECTED_SIG_PUBLIC ||
        sig->length_secret_key != QV_EXPECTED_SIG_SECRET ||
        sig->length_signature != QV_EXPECTED_SIGNATURE)
        goto cleanup;

    public_key = OPENSSL_malloc(sig->length_public_key);
    if (!public_key) goto cleanup;

    secret_key = qv_secure_alloc(sig->length_secret_key,
                                 &secret_mapping);
    if (!secret_key) goto cleanup;

    if (OQS_SIG_keypair(sig, public_key, secret_key) != OQS_SUCCESS)
        goto cleanup;

    if (!qv_write_new_file(public_path, public_key,
                           sig->length_public_key))
        goto cleanup;

    public_written = 1;

    if (!qv_encrypt_private_key(
            private_path,
            QV_SIG_ID,
            password,
            password_len,
            secret_key,
            sig->length_secret_key))
        goto cleanup;

    ok = 1;

cleanup:
    if (!ok && public_written)
        unlink(public_path);

    qv_secure_free(secret_key, secret_mapping);
    OPENSSL_free(public_key);
    OQS_SIG_free(sig);
    return ok;
}


int qv_sign_data(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t **signature,
    size_t *signature_len
) {
    OQS_SIG *sig = NULL;
    uint8_t *secret_key = NULL;
    size_t secret_mapping = 0;
    uint8_t *result = NULL;
    size_t result_len = 0;
    char private_path[PATH_MAX];
    int ok = 0;

    if (!key_directory || !qv_valid_password(password, password_len) ||
        !data || data_len == 0 || !signature || !signature_len)
        return 0;

    *signature = NULL;
    *signature_len = 0;

    if (!qv_build_path(private_path, sizeof(private_path),
                       key_directory, QV_SIG_PRIVATE))
        return 0;

    sig = OQS_SIG_new(QV_SIG_ALGORITHM);
    if (!sig) goto cleanup;

    if (sig->length_secret_key != QV_EXPECTED_SIG_SECRET ||
        sig->length_signature != QV_EXPECTED_SIGNATURE)
        goto cleanup;

    if (!qv_decrypt_private_key(
            private_path,
            QV_SIG_ID,
            password,
            password_len,
            sig->length_secret_key,
            &secret_key,
            &secret_mapping))
        goto cleanup;

    result = OPENSSL_malloc(sig->length_signature);
    if (!result) goto cleanup;

    if (OQS_SIG_sign(sig, result, &result_len,
                     data, data_len, secret_key) != OQS_SUCCESS)
        goto cleanup;

    if (result_len == 0 || result_len > sig->length_signature)
        goto cleanup;

    *signature = result;
    *signature_len = result_len;
    result = NULL;
    ok = 1;

cleanup:
    qv_secure_free(secret_key, secret_mapping);
    OPENSSL_clear_free(result, sig ? sig->length_signature : 0);
    OQS_SIG_free(sig);
    return ok;
}


int qv_verify_signature(
    const char *key_directory,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *signature,
    size_t signature_len
) {
    OQS_SIG *sig = NULL;
    uint8_t *public_key = NULL;
    size_t public_key_len = 0;
    char public_path[PATH_MAX];
    int result = 0;

    if (!key_directory || !data || data_len == 0 ||
        !signature || signature_len != QV_EXPECTED_SIGNATURE)
        return 0;

    if (!qv_build_path(public_path, sizeof(public_path),
                       key_directory, QV_SIG_PUBLIC))
        return 0;

    sig = OQS_SIG_new(QV_SIG_ALGORITHM);
    if (!sig) goto cleanup;

    if (sig->length_public_key != QV_EXPECTED_SIG_PUBLIC ||
        sig->length_signature != QV_EXPECTED_SIGNATURE)
        goto cleanup;

    if (!qv_read_file(public_path, &public_key, &public_key_len,
                      QV_EXPECTED_SIG_PUBLIC, 0))
        goto cleanup;

    if (public_key_len != sig->length_public_key)
        goto cleanup;

    result = (OQS_SIG_verify(
        sig,
        data,
        data_len,
        signature,
        signature_len,
        public_key
    ) == OQS_SUCCESS) ? 1 : 0;

cleanup:
    OPENSSL_clear_free(public_key, public_key_len);
    OQS_SIG_free(sig);
    return result;
}


int qv_encrypt_file(
    const char *key_directory,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **encrypted,
    size_t *encrypted_len
) {
    OQS_KEM *kem = NULL;
    uint8_t *public_key = NULL;
    size_t public_key_len = 0;
    uint8_t *shared_secret = NULL;
    size_t shared_mapping = 0;
    uint8_t *aes_key = NULL;
    size_t key_mapping = 0;
    uint8_t *output = NULL;
    size_t total_len;
    size_t ciphertext_offset;
    char public_path[PATH_MAX];
    int ok = 0;

    if (!key_directory || (!plaintext && plaintext_len != 0) ||
        !encrypted || !encrypted_len || plaintext_len > INT_MAX)
        return 0;

    *encrypted = NULL;
    *encrypted_len = 0;

    if (plaintext_len > SIZE_MAX - QV_FILE_HEADER_LEN -
                        QV_EXPECTED_KEM_CIPHERTEXT - QV_TAG_LEN)
        return 0;

    if (!qv_build_path(public_path, sizeof(public_path),
                       key_directory, QV_KEM_PUBLIC))
        return 0;

    kem = OQS_KEM_new(QV_KEM_ALGORITHM);
    if (!kem) goto cleanup;

    if (kem->length_public_key != QV_EXPECTED_KEM_PUBLIC ||
        kem->length_ciphertext != QV_EXPECTED_KEM_CIPHERTEXT ||
        kem->length_shared_secret != QV_EXPECTED_SHARED_SECRET)
        goto cleanup;

    if (!qv_read_file(public_path, &public_key, &public_key_len,
                      QV_EXPECTED_KEM_PUBLIC, 0))
        goto cleanup;

    if (public_key_len != kem->length_public_key)
        goto cleanup;

    shared_secret = qv_secure_alloc(kem->length_shared_secret,
                                    &shared_mapping);
    aes_key = qv_secure_alloc(QV_KEY_LEN, &key_mapping);
    if (!shared_secret || !aes_key) goto cleanup;

    total_len = QV_FILE_HEADER_LEN + kem->length_ciphertext +
                plaintext_len + QV_TAG_LEN;
    ciphertext_offset = QV_FILE_HEADER_LEN + kem->length_ciphertext;

    output = OPENSSL_malloc(total_len);
    if (!output) goto cleanup;

    memcpy(output, QV_FILE_MAGIC, 4);
    output[4] = QV_FILE_VERSION;
    output[5] = (uint8_t)(kem->length_ciphertext >> 8);
    output[6] = (uint8_t)kem->length_ciphertext;

    if (RAND_bytes(output + 7, QV_SALT_LEN) != 1 ||
        RAND_bytes(output + 39, QV_NONCE_LEN) != 1)
        goto cleanup;

    if (OQS_KEM_encaps(
            kem,
            output + QV_FILE_HEADER_LEN,
            shared_secret,
            public_key) != OQS_SUCCESS)
        goto cleanup;

    if (!qv_derive_file_key(shared_secret, output + 7, aes_key))
        goto cleanup;

    if (!qv_aes_gcm_encrypt(
            aes_key,
            output + 39,
            output,
            ciphertext_offset,
            plaintext,
            plaintext_len,
            output + ciphertext_offset,
            output + ciphertext_offset + plaintext_len))
        goto cleanup;

    *encrypted = output;
    *encrypted_len = total_len;
    output = NULL;
    ok = 1;

cleanup:
    OPENSSL_clear_free(public_key, public_key_len);
    qv_secure_free(shared_secret, shared_mapping);
    qv_secure_free(aes_key, key_mapping);
    OPENSSL_clear_free(output, output ? total_len : 0);
    OQS_KEM_free(kem);
    return ok;
}


int qv_decrypt_file(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *encrypted,
    size_t encrypted_len,
    uint8_t **plaintext,
    size_t *plaintext_len
) {
    OQS_KEM *kem = NULL;
    uint8_t *kem_secret = NULL;
    size_t kem_mapping = 0;
    uint8_t *shared_secret = NULL;
    size_t shared_mapping = 0;
    uint8_t *aes_key = NULL;
    size_t key_mapping = 0;
    uint8_t *output = NULL;
    size_t output_allocation = 0;
    size_t ciphertext_offset;
    size_t cleartext_len;
    char private_path[PATH_MAX];
    int ok = 0;

    if (!key_directory || !password || !encrypted ||
        !plaintext || !plaintext_len)
        return 0;

    *plaintext = NULL;
    *plaintext_len = 0;

    if (encrypted_len < QV_FILE_HEADER_LEN +
                        QV_EXPECTED_KEM_CIPHERTEXT + QV_TAG_LEN)
        return 0;

    if (memcmp(encrypted, QV_FILE_MAGIC, 4) != 0 ||
        encrypted[4] != QV_FILE_VERSION ||
        qv_get_u16(encrypted + 5) != QV_EXPECTED_KEM_CIPHERTEXT)
        return 0;

    ciphertext_offset = QV_FILE_HEADER_LEN +
                        QV_EXPECTED_KEM_CIPHERTEXT;

    cleartext_len = encrypted_len - ciphertext_offset - QV_TAG_LEN;

    if (cleartext_len > INT_MAX)
        return 0;

    if (!qv_build_path(private_path, sizeof(private_path),
                       key_directory, QV_KEM_PRIVATE))
        return 0;

    kem = OQS_KEM_new(QV_KEM_ALGORITHM);
    if (!kem) goto cleanup;

    if (kem->length_ciphertext != QV_EXPECTED_KEM_CIPHERTEXT ||
        kem->length_secret_key != QV_EXPECTED_KEM_SECRET ||
        kem->length_shared_secret != QV_EXPECTED_SHARED_SECRET)
        goto cleanup;

    if (!qv_decrypt_private_key(
            private_path,
            QV_KEM_ID,
            password,
            password_len,
            kem->length_secret_key,
            &kem_secret,
            &kem_mapping))
        goto cleanup;

    shared_secret = qv_secure_alloc(kem->length_shared_secret,
                                    &shared_mapping);
    aes_key = qv_secure_alloc(QV_KEY_LEN, &key_mapping);
    if (!shared_secret || !aes_key)
        goto cleanup;

    if (OQS_KEM_decaps(
            kem,
            shared_secret,
            encrypted + QV_FILE_HEADER_LEN,
            kem_secret) != OQS_SUCCESS)
        goto cleanup;

    if (!qv_derive_file_key(shared_secret, encrypted + 7, aes_key))
        goto cleanup;

    output_allocation = cleartext_len ? cleartext_len : 1;
    output = OPENSSL_malloc(output_allocation);
    if (!output)
        goto cleanup;

    if (!qv_aes_gcm_decrypt(
            aes_key,
            encrypted + 39,
            encrypted,
            ciphertext_offset,
            encrypted + ciphertext_offset,
            cleartext_len,
            encrypted + ciphertext_offset + cleartext_len,
            output))
        goto cleanup;

    *plaintext = output;
    *plaintext_len = cleartext_len;
    output = NULL;
    ok = 1;

cleanup:
    qv_secure_free(kem_secret, kem_mapping);
    qv_secure_free(shared_secret, shared_mapping);
    qv_secure_free(aes_key, key_mapping);
    OPENSSL_clear_free(output, output_allocation);
    OQS_KEM_free(kem);
    return ok;
}

void qv_free_buffer(uint8_t *buffer, size_t buffer_len) {
    if (buffer)
        OPENSSL_clear_free(buffer, buffer_len);
}
