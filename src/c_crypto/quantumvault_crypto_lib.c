#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "quantumvault_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#define QV_KEY_ALGORITHM "ML-KEM-768"
#define QV_PRIVATE_KEY_FILE "private.pem"
#define QV_PUBLIC_KEY_FILE "public.pem"
#define QV_MLDSA_PRIVATE_KEY_FILE "mldsa_private.pem"
#define QV_MLDSA_PUBLIC_KEY_FILE "mldsa_public.pem"
#define QV_KEY_LEN 32
#define QV_NONCE_LEN 12
#define QV_TAG_LEN 16
#define QV_SALT_LEN 32


/* Allocate dedicated, page-aligned memory for sensitive data. */
static void *qv_secure_alloc(size_t size, size_t *mapping_len) {
    long page_size = sysconf(_SC_PAGESIZE);
    size_t length;
    void *memory;

    if (!mapping_len || size == 0 || page_size <= 0)
        return NULL;

    if (size > SIZE_MAX - ((size_t)page_size - 1))
        return NULL;

    length = ((size + (size_t)page_size - 1) / (size_t)page_size)
             * (size_t)page_size;

    memory = mmap(NULL, length, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (memory == MAP_FAILED)
        return NULL;

    if (mlock(memory, length) != 0) {
        munmap(memory, length);
        return NULL;
    }

    *mapping_len = length;
    return memory;
}

/* Wipe sensitive data before unlocking and releasing its pages. */
static void qv_secure_free(void *memory, size_t mapping_len) {
    if (!memory || mapping_len == 0)
        return;

    explicit_bzero(memory, mapping_len);
    munlock(memory, mapping_len);
    munmap(memory, mapping_len);
}
 #define QVPK_MAGIC "QVPK"
#define QVPK_VERSION 1
#define QVPK_ITERATIONS 600000
#define QVPK_HEADER_LEN 57
#define QVPK_TAG_LEN QV_TAG_LEN
#define QVPK_MAX_PASSWORD_LEN 1024

/*
 * Serialize a private key as PKCS#8 DER and protect it with
 * PBKDF2-HMAC-SHA256 and AES-256-GCM.
 *
 * Envelope layout:
 * magic(4) | version(1) | iterations(4) | salt(32) |
 * nonce(12) | DER length(4) | ciphertext | GCM tag(16)
 */
static int qv_encrypt_private_key(
    EVP_PKEY *private_key,
    const uint8_t *password,
    size_t password_len,
    uint8_t **envelope,
    size_t *envelope_len
) {
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_CIPHER_CTX *cipher_ctx = NULL;
    uint8_t *der = NULL;
    uint8_t *output = NULL;
    uint8_t *aes_key = NULL;
    size_t aes_mapping_len = 0;
    unsigned char salt[QV_SALT_LEN];
    unsigned char nonce[QV_NONCE_LEN];
    unsigned char tag[QV_TAG_LEN];
    unsigned char *der_cursor;
    int der_len = 0;
    int aad_len = 0;
    int encrypted_len = 0;
    int final_len = 0;
    size_t total_len = 0;
int result = 0;

    if (!private_key || !password || password_len == 0 ||
        password_len > QVPK_MAX_PASSWORD_LEN ||
        password_len > INT_MAX || !envelope || !envelope_len)
        return 0;

    *envelope = NULL;
    *envelope_len = 0;

    p8 = EVP_PKEY2PKCS8(private_key);
    if (!p8)
        goto cleanup;

    der_len = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
    if (der_len <= 0)
        goto cleanup;

    der = OPENSSL_malloc((size_t)der_len);
    if (!der)
        goto cleanup;

    der_cursor = der;
    if (i2d_PKCS8_PRIV_KEY_INFO(p8, &der_cursor) != der_len)
        goto cleanup;

    total_len = QVPK_HEADER_LEN + (size_t)der_len + QVPK_TAG_LEN;

    output = OPENSSL_zalloc(total_len);
    if (!output)
        goto cleanup;

    aes_key = qv_secure_alloc(QV_KEY_LEN, &aes_mapping_len);
    if (!aes_key)
        goto cleanup;

    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        RAND_bytes(nonce, sizeof(nonce)) != 1)
        goto cleanup;

    memcpy(output, QVPK_MAGIC, 4);
    output[4] = QVPK_VERSION;

    output[5] = (unsigned char)((QVPK_ITERATIONS >> 24) & 0xff);
    output[6] = (unsigned char)((QVPK_ITERATIONS >> 16) & 0xff);
    output[7] = (unsigned char)((QVPK_ITERATIONS >> 8) & 0xff);
    output[8] = (unsigned char)(QVPK_ITERATIONS & 0xff);

    memcpy(output + 9, salt, QV_SALT_LEN);
    memcpy(output + 41, nonce, QV_NONCE_LEN);

    output[53] = (unsigned char)(((uint32_t)der_len >> 24) & 0xff);
    output[54] = (unsigned char)(((uint32_t)der_len >> 16) & 0xff);
    output[55] = (unsigned char)(((uint32_t)der_len >> 8) & 0xff);
    output[56] = (unsigned char)((uint32_t)der_len & 0xff);

    if (PKCS5_PBKDF2_HMAC(
            (const char *)password,
            (int)password_len,
            salt,
            sizeof(salt),
            QVPK_ITERATIONS,
            EVP_sha256(),
            QV_KEY_LEN,
            aes_key
        ) != 1)
        goto cleanup;

    cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx)
        goto cleanup;

    if (EVP_EncryptInit_ex(
            cipher_ctx, EVP_aes_256_gcm(), NULL, NULL, NULL
        ) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx, EVP_CTRL_GCM_SET_IVLEN, QV_NONCE_LEN, NULL
        ) != 1)
        goto cleanup;

    if (EVP_EncryptInit_ex(
            cipher_ctx, NULL, NULL, aes_key, nonce
        ) != 1)
        goto cleanup;

    if (EVP_EncryptUpdate(
            cipher_ctx, NULL, &aad_len,
            output, QVPK_HEADER_LEN
        ) != 1)
        goto cleanup;

    if (EVP_EncryptUpdate(
            cipher_ctx,
            output + QVPK_HEADER_LEN,
            &encrypted_len,
            der,
            der_len
        ) != 1)
        goto cleanup;

    if (EVP_EncryptFinal_ex(
            cipher_ctx,
            output + QVPK_HEADER_LEN + encrypted_len,
            &final_len
        ) != 1)
        goto cleanup;

    if ((size_t)(encrypted_len + final_len) != (size_t)der_len)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx, EVP_CTRL_GCM_GET_TAG, QV_TAG_LEN, tag
        ) != 1)
        goto cleanup;

    memcpy(output + QVPK_HEADER_LEN + (size_t)der_len,
           tag, QV_TAG_LEN);

    *envelope = output;
    *envelope_len = total_len;
    output = NULL;
    result = 1;

cleanup:
    if (der)
        OPENSSL_clear_free(der, der_len > 0 ? (size_t)der_len : 0);

    if (output)
        OPENSSL_clear_free(output, total_len);

    if (aes_key)
        qv_secure_free(aes_key, aes_mapping_len);

    EVP_CIPHER_CTX_free(cipher_ctx);
    PKCS8_PRIV_KEY_INFO_free(p8);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(nonce, sizeof(nonce));
    OPENSSL_cleanse(tag, sizeof(tag));

    return result;
}
static EVP_PKEY *qv_decrypt_private_key(
    const uint8_t *envelope,
    size_t envelope_len,
    const uint8_t *password,
    size_t password_len
) {
    EVP_CIPHER_CTX *cipher_ctx = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    EVP_PKEY *private_key = NULL;

    uint8_t *aes_key = NULL;
    uint8_t *der = NULL;
    size_t aes_mapping_len = 0;
    size_t der_mapping_len = 0;

    uint32_t iterations;
    uint32_t der_len;
    size_t expected_len;

    int aad_len = 0;
    int decrypted_len = 0;
    int final_len = 0;
    const unsigned char *der_cursor;

    if (!envelope || !password || password_len == 0 ||
        password_len > QVPK_MAX_PASSWORD_LEN ||
        password_len > INT_MAX ||
        envelope_len < QVPK_HEADER_LEN + QVPK_TAG_LEN)
        return NULL;

    if (memcmp(envelope, QVPK_MAGIC, 4) != 0 ||
        envelope[4] != QVPK_VERSION)
        return NULL;

    iterations = ((uint32_t)envelope[5] << 24) |
                 ((uint32_t)envelope[6] << 16) |
                 ((uint32_t)envelope[7] << 8) |
                 (uint32_t)envelope[8];

    if (iterations != QVPK_ITERATIONS)
        return NULL;

    der_len = ((uint32_t)envelope[53] << 24) |
              ((uint32_t)envelope[54] << 16) |
              ((uint32_t)envelope[55] << 8) |
              (uint32_t)envelope[56];

    if (der_len == 0 || der_len > INT_MAX)
        return NULL;

    expected_len = QVPK_HEADER_LEN + (size_t)der_len + QVPK_TAG_LEN;

    if (envelope_len != expected_len)
        return NULL;

    aes_key = qv_secure_alloc(QV_KEY_LEN, &aes_mapping_len);
    if (!aes_key)
        goto cleanup;

    der = qv_secure_alloc((size_t)der_len, &der_mapping_len);
    if (!der)
        goto cleanup;

    if (PKCS5_PBKDF2_HMAC(
            (const char *)password,
            (int)password_len,
            envelope + 9,
            QV_SALT_LEN,
            (int)iterations,
            EVP_sha256(),
            QV_KEY_LEN,
            aes_key
        ) != 1)
        goto cleanup;

    cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx)
        goto cleanup;

    if (EVP_DecryptInit_ex(
            cipher_ctx, EVP_aes_256_gcm(), NULL, NULL, NULL
        ) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx, EVP_CTRL_GCM_SET_IVLEN, QV_NONCE_LEN, NULL
        ) != 1)
        goto cleanup;

    if (EVP_DecryptInit_ex(
            cipher_ctx, NULL, NULL, aes_key, envelope + 41
        ) != 1)
        goto cleanup;

    if (EVP_DecryptUpdate(
            cipher_ctx, NULL, &aad_len,
            envelope, QVPK_HEADER_LEN
        ) != 1)
        goto cleanup;

    if (EVP_DecryptUpdate(
            cipher_ctx,
            der,
            &decrypted_len,
            envelope + QVPK_HEADER_LEN,
            (int)der_len
        ) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx,
            EVP_CTRL_GCM_SET_TAG,
            QV_TAG_LEN,
            (void *)(envelope + QVPK_HEADER_LEN + (size_t)der_len)
        ) != 1)
        goto cleanup;

    if (EVP_DecryptFinal_ex(
            cipher_ctx, der + decrypted_len, &final_len
        ) != 1)
        goto cleanup;

    if ((size_t)(decrypted_len + final_len) != (size_t)der_len)
        goto cleanup;

    der_cursor = der;
    p8 = d2i_PKCS8_PRIV_KEY_INFO(
        NULL, &der_cursor, (long)der_len
    );

    if (!p8 || der_cursor != der + der_len)
        goto cleanup;

    private_key = EVP_PKCS82PKEY(p8);

cleanup:
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_CIPHER_CTX_free(cipher_ctx);

    if (der)
        qv_secure_free(der, der_mapping_len);

    if (aes_key)
        qv_secure_free(aes_key, aes_mapping_len);

    return private_key;
}
int qv_generate_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
) {
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    uint8_t *encrypted_private = NULL;
    size_t encrypted_len = 0;
    char private_path[PATH_MAX];
    char public_path[PATH_MAX];
    FILE *private_file = NULL;
    FILE *public_file = NULL;
    int result = 0;
    int private_created = 0;
    int public_created = 0;

    if (!key_directory || !*key_directory || !password ||
        password_len == 0 || password_len > QVPK_MAX_PASSWORD_LEN)
        return 0;

    if (mkdir(key_directory, 0700) != 0 && errno != EEXIST)
        return 0;

    struct stat st;
    if (stat(key_directory, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid())
        return 0;

    if (chmod(key_directory, 0700) != 0)
        return 0;

    int private_len = snprintf(private_path, sizeof(private_path), "%s/%s",
                               key_directory, QV_PRIVATE_KEY_FILE);
    int public_len = snprintf(public_path, sizeof(public_path), "%s/%s",
                              key_directory, QV_PUBLIC_KEY_FILE);
    if (private_len < 0 || (size_t)private_len >= sizeof(private_path) ||
        public_len < 0 || (size_t)public_len >= sizeof(public_path))
        return 0;

    if (access(private_path, F_OK) == 0 || access(public_path, F_OK) == 0)
        return 0;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, QV_KEY_ALGORITHM, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_generate(ctx, &key) <= 0)
        goto cleanup;

    if (!qv_encrypt_private_key(
            key, password, password_len,
            &encrypted_private, &encrypted_len))
        goto cleanup;

    int private_fd = open(private_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (private_fd < 0)
        goto cleanup;
private_created = 1;

    private_file = fdopen(private_fd, "wb");
    if (!private_file) {
        close(private_fd);
        
        goto cleanup;
    }

    if (fwrite(encrypted_private, 1, encrypted_len, private_file)
            != encrypted_len ||
        fflush(private_file) != 0 || fsync(fileno(private_file)) != 0)
        goto cleanup;

    if (fclose(private_file) != 0) {
        private_file = NULL;
        goto cleanup;
    }
    private_file = NULL;

    int public_fd = open(public_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (public_fd < 0)
        goto cleanup;
public_created = 1;

    public_file = fdopen(public_fd, "wb");
if (!public_file) {
    close(public_fd);
    goto cleanup;
}
  

    if (!PEM_write_PUBKEY(public_file, key) ||
        fflush(public_file) != 0 || fsync(fileno(public_file)) != 0)
        goto cleanup;

    if (fclose(public_file) != 0) {
        public_file = NULL;
        goto cleanup;
    }
    public_file = NULL;

    result = 1;

cleanup:
    if (private_file)
        fclose(private_file);
    if (public_file)
        fclose(public_file);
    if (!result) {
    if (private_created)
        unlink(private_path);

    if (public_created)
        unlink(public_path);
}
    if (encrypted_private)
        OPENSSL_clear_free(encrypted_private, encrypted_len);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return result;
}

static int qv_derive_aes_key(
    const unsigned char *secret,
    size_t secret_len,
    const unsigned char *salt,
    unsigned char *aes_key
) {
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *ctx = NULL;
    int success = 0;

    char digest[] = "SHA256";
    char mode[] = "EXTRACT_AND_EXPAND";
    const unsigned char info[] = "QuantumVault file encryption v1";

    if (!secret || !secret_len || !salt || !aes_key)
        return 0;

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf)
        goto cleanup;

    ctx = EVP_KDF_CTX_new(kdf);
    if (!ctx)
        goto cleanup;

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_MODE, mode, 0),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_KEY, (void *)secret, secret_len),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, (void *)salt, QV_SALT_LEN),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, (void *)info, sizeof(info) - 1),
        OSSL_PARAM_construct_end()
    };

    if (EVP_KDF_derive(ctx, aes_key, QV_KEY_LEN, params) <= 0)
        goto cleanup;

    success = 1;

cleanup:
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return success;
}

int qv_encrypt_file(
    const char *key_directory,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **encrypted,
    size_t *encrypted_len
) {
    EVP_PKEY *public_key = NULL;
    EVP_PKEY_CTX *kem_ctx = NULL;
    EVP_CIPHER_CTX *cipher_ctx = NULL;
    FILE *key_file = NULL;

    unsigned char *kem_ciphertext = NULL;
    unsigned char *shared_secret = NULL;
    unsigned char *aes_key = NULL;
    size_t aes_mapping_len = 0;

    unsigned char salt[QV_SALT_LEN];
    unsigned char nonce[QV_NONCE_LEN];
    unsigned char *output = NULL;

    size_t kem_len = 0;
    size_t secret_len = 0;
    size_t shared_secret_mapping_len = 0;
    size_t total_len = 0;
    size_t header_len = 51;

    char public_path[PATH_MAX];
    int path_len;
    int out_len = 0;
    int final_len = 0;
    int success = 0;

    if (!key_directory || !*key_directory ||
        (!plaintext && plaintext_len != 0) ||
        !encrypted || !encrypted_len ||
        plaintext_len > INT_MAX)
        return 0;

    *encrypted = NULL;
    *encrypted_len = 0;

    aes_key = qv_secure_alloc(QV_KEY_LEN, &aes_mapping_len);
    if (!aes_key)
        goto cleanup;

    path_len = snprintf(public_path, sizeof(public_path),
                        "%s/%s", key_directory, QV_PUBLIC_KEY_FILE);
    if (path_len < 0 || (size_t)path_len >= sizeof(public_path))
        goto cleanup;

    key_file = fopen(public_path, "rb");
    if (!key_file)
        goto cleanup;

    public_key = PEM_read_PUBKEY(key_file, NULL, NULL, NULL);
    fclose(key_file);
    key_file = NULL;

    if (!public_key)
        goto cleanup;

    kem_ctx = EVP_PKEY_CTX_new(public_key, NULL);
    if (!kem_ctx ||
        EVP_PKEY_encapsulate_init(kem_ctx, NULL) <= 0 ||
        EVP_PKEY_encapsulate(kem_ctx, NULL, &kem_len,
                             NULL, &secret_len) <= 0 ||
        kem_len > UINT16_MAX)
        goto cleanup;

    kem_ciphertext = OPENSSL_malloc(kem_len);
    shared_secret = qv_secure_alloc(secret_len, &shared_secret_mapping_len);
    if (!kem_ciphertext || !shared_secret ||
        EVP_PKEY_encapsulate(kem_ctx, kem_ciphertext, &kem_len,
                             shared_secret, &secret_len) <= 0)
        goto cleanup;

    if (RAND_bytes(salt, sizeof(salt)) != 1 ||
        RAND_bytes(nonce, sizeof(nonce)) != 1 ||
        !qv_derive_aes_key(shared_secret, secret_len, salt, aes_key))
        goto cleanup;

    if (plaintext_len > SIZE_MAX - header_len - kem_len - QV_TAG_LEN)
        goto cleanup;

    total_len = header_len + kem_len + plaintext_len + QV_TAG_LEN;
    output = OPENSSL_malloc(total_len);
    if (!output)
        goto cleanup;

    memcpy(output, "QVLT", 4);
    output[4] = 1;
    output[5] = (unsigned char)(kem_len >> 8);
    output[6] = (unsigned char)(kem_len & 0xff);
    memcpy(output + 7, salt, QV_SALT_LEN);
    memcpy(output + 7 + QV_SALT_LEN, nonce, QV_NONCE_LEN);
    memcpy(output + header_len, kem_ciphertext, kem_len);

    cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx ||
        EVP_EncryptInit_ex(cipher_ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cipher_ctx, EVP_CTRL_GCM_SET_IVLEN,
                            QV_NONCE_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(cipher_ctx, NULL, NULL,
                           aes_key, nonce) != 1)
        goto cleanup;

    if (plaintext_len > 0 &&
        EVP_EncryptUpdate(cipher_ctx, output + header_len + kem_len,
                          &out_len, plaintext,
                          (int)plaintext_len) != 1)
        goto cleanup;

    if (EVP_EncryptFinal_ex(
            cipher_ctx,
            output + header_len + kem_len + out_len,
            &final_len) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx, EVP_CTRL_GCM_GET_TAG, QV_TAG_LEN,
            output + total_len - QV_TAG_LEN) != 1)
        goto cleanup;

    *encrypted = output;
    *encrypted_len = total_len;
    output = NULL;
    success = 1;

cleanup:
    qv_secure_free(aes_key, aes_mapping_len);
    qv_secure_free(shared_secret, shared_secret_mapping_len);
    OPENSSL_clear_free(kem_ciphertext, kem_len);
    OPENSSL_clear_free(output, total_len);

    EVP_CIPHER_CTX_free(cipher_ctx);
    EVP_PKEY_CTX_free(kem_ctx);
    EVP_PKEY_free(public_key);

    return success;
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
    EVP_PKEY *private_key = NULL;
    EVP_PKEY_CTX *kem_ctx = NULL;
    EVP_CIPHER_CTX *cipher_ctx = NULL;
    unsigned char *shared_secret = NULL;
    unsigned char *aes_key = NULL;
    size_t aes_mapping_len = 0;
    unsigned char *output = NULL;
    FILE *key_file = NULL;
    uint8_t *key_envelope = NULL;
    size_t key_envelope_len = 0;

    size_t header_len = 51;
    size_t kem_len = 0;
    size_t secret_len = 0;
    size_t shared_secret_mapping_len = 0;
    size_t ciphertext_len = 0;
    size_t output_len = 0;

    int out_len = 0;
    int final_len = 0;
    int success = 0;

    if (!key_directory || !*key_directory ||
        !password || password_len == 0 ||
        password_len > QVPK_MAX_PASSWORD_LEN ||
        !encrypted || !plaintext || !plaintext_len ||
        encrypted_len < header_len + QV_TAG_LEN ||
        encrypted_len > INT_MAX)
        return 0;

    *plaintext = NULL;
    *plaintext_len = 0;

    aes_key = qv_secure_alloc(QV_KEY_LEN, &aes_mapping_len);
    if (!aes_key)
        goto cleanup;

    if (memcmp(encrypted, "QVLT", 4) != 0 || encrypted[4] != 1)
        goto cleanup;

    kem_len = ((size_t)encrypted[5] << 8) | encrypted[6];

    if (kem_len == 0 ||
        kem_len > encrypted_len - header_len - QV_TAG_LEN)
        goto cleanup;

    ciphertext_len = encrypted_len - header_len - kem_len - QV_TAG_LEN;

    char private_path[PATH_MAX];
    int path_len = snprintf(
        private_path, sizeof(private_path),
        "%s/%s", key_directory, QV_PRIVATE_KEY_FILE
    );
    if (path_len < 0 || (size_t)path_len >= sizeof(private_path))
        goto cleanup;

    key_file = fopen(private_path, "rb");
    if (!key_file)
        goto cleanup;

    if (fseek(key_file, 0, SEEK_END) != 0)
        goto cleanup;

    long key_file_size = ftell(key_file);
    if (key_file_size <= 0)
        goto cleanup;

    key_envelope_len = (size_t)key_file_size;

    if (fseek(key_file, 0, SEEK_SET) != 0)
        goto cleanup;

    key_envelope = OPENSSL_malloc(key_envelope_len);
    if (!key_envelope)
        goto cleanup;

    if (fread(key_envelope, 1, key_envelope_len, key_file) != key_envelope_len)
        goto cleanup;

    if (fclose(key_file) != 0) {
        key_file = NULL;
        goto cleanup;
    }
    key_file = NULL;

    private_key = qv_decrypt_private_key(
        key_envelope, key_envelope_len, password, password_len
    );
    if (!private_key)
        goto cleanup;

    kem_ctx = EVP_PKEY_CTX_new(private_key, NULL);
    if (!kem_ctx ||
        EVP_PKEY_decapsulate_init(kem_ctx, NULL) <= 0 ||
        EVP_PKEY_decapsulate(kem_ctx, NULL, &secret_len,
                             encrypted + header_len, kem_len) <= 0)
        goto cleanup;

    shared_secret = qv_secure_alloc(secret_len, &shared_secret_mapping_len);
    if (!shared_secret ||
        EVP_PKEY_decapsulate(kem_ctx, shared_secret, &secret_len,
                             encrypted + header_len, kem_len) <= 0)
        goto cleanup;

    if (!qv_derive_aes_key(shared_secret, secret_len,
                           encrypted + 7, aes_key))
        goto cleanup;

    output_len = ciphertext_len ? ciphertext_len : 1;
    output = OPENSSL_malloc(output_len);
    if (!output)
        goto cleanup;

    cipher_ctx = EVP_CIPHER_CTX_new();
    if (!cipher_ctx ||
        EVP_DecryptInit_ex(cipher_ctx, EVP_aes_256_gcm(),
                           NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cipher_ctx, EVP_CTRL_GCM_SET_IVLEN,
                            QV_NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(cipher_ctx, NULL, NULL, aes_key,
                           encrypted + 7 + QV_SALT_LEN) != 1)
        goto cleanup;

    if (ciphertext_len > 0 &&
        EVP_DecryptUpdate(cipher_ctx, output, &out_len,
                          encrypted + header_len + kem_len,
                          (int)ciphertext_len) != 1)
        goto cleanup;

    if (EVP_CIPHER_CTX_ctrl(
            cipher_ctx, EVP_CTRL_GCM_SET_TAG, QV_TAG_LEN,
            (void *)(encrypted + encrypted_len - QV_TAG_LEN)) != 1)
        goto cleanup;

    if (EVP_DecryptFinal_ex(cipher_ctx, output + out_len,
                            &final_len) != 1)
        goto cleanup;

    *plaintext = output;
    *plaintext_len = (size_t)(out_len + final_len);
    output = NULL;
    success = 1;

cleanup:
    if (key_file)
        fclose(key_file);
    OPENSSL_clear_free(key_envelope, key_envelope_len);

    qv_secure_free(aes_key, aes_mapping_len);
    qv_secure_free(shared_secret, shared_secret_mapping_len);
    OPENSSL_clear_free(output, output_len);

    EVP_CIPHER_CTX_free(cipher_ctx);
    EVP_PKEY_CTX_free(kem_ctx);
    EVP_PKEY_free(private_key);

    return success;
}

void qv_free_buffer(uint8_t *buffer, size_t buffer_len) {
    if (buffer)
        OPENSSL_clear_free(buffer, buffer_len);
}
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/crypto.h>

int qv_generate_signing_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
) {
    char private_path[4096], public_path[4096];
    FILE *priv = NULL, *pub = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    uint8_t *envelope = NULL;
    size_t envelope_len = 0;
    int result = 0;
    int private_created = 0;
    int public_created = 0;

    if (!key_directory || !*key_directory ||
        !password || password_len == 0 ||
        password_len > QVPK_MAX_PASSWORD_LEN)
        return 0;

    int private_path_len = snprintf(
        private_path, sizeof(private_path),
        "%s/%s", key_directory, QV_MLDSA_PRIVATE_KEY_FILE
    );
    int public_path_len = snprintf(
        public_path, sizeof(public_path),
        "%s/%s", key_directory, QV_MLDSA_PUBLIC_KEY_FILE
    );

    if (private_path_len < 0 ||
        (size_t)private_path_len >= sizeof(private_path) ||
        public_path_len < 0 ||
        (size_t)public_path_len >= sizeof(public_path))
        return 0;

    /* Never overwrite existing or legacy key files. */
    if (access(private_path, F_OK) == 0 ||
        access(public_path, F_OK) == 0)
        return 0;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_generate(ctx, &key) <= 0)
        goto cleanup;

    if (!qv_encrypt_private_key(key, password, password_len,
                                &envelope, &envelope_len))
        goto cleanup;

    priv = fopen(private_path, "wx");
    if (!priv)
        goto cleanup;
    private_created = 1;

    if (fwrite(envelope, 1, envelope_len, priv) != envelope_len ||
        fflush(priv) != 0 || fsync(fileno(priv)) != 0)
        goto cleanup;

    if (fclose(priv) != 0) {
        priv = NULL;
        goto cleanup;
    }
    priv = NULL;
    if (chmod(private_path, 0600) != 0)
        goto cleanup;

    pub = fopen(public_path, "wx");
    if (!pub)
        goto cleanup;
    public_created = 1;

    if (PEM_write_PUBKEY(pub, key) != 1 ||
        fflush(pub) != 0 || fsync(fileno(pub)) != 0)
        goto cleanup;

    if (fclose(pub) != 0) {
        pub = NULL;
        goto cleanup;
    }
    pub = NULL;
    if (chmod(public_path, 0644) != 0)
        goto cleanup;

    result = 1;

cleanup:
    if (priv) fclose(priv);
    if (pub) fclose(pub);

    if (!result) {
        if (private_created) unlink(private_path);
        if (public_created) unlink(public_path);
    }

    OPENSSL_clear_free(envelope, envelope_len);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return result;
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
    char path[4096];
    FILE *file = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    uint8_t *envelope = NULL;
    size_t envelope_len = 0;
    uint8_t *buffer = NULL;
    size_t length = 0;
    int result = 0;

    if (!key_directory || !*key_directory ||
        !password || password_len == 0 ||
        password_len > QVPK_MAX_PASSWORD_LEN ||
        !signature || !signature_len ||
        (!data && data_len != 0))
        return 0;

    *signature = NULL;
    *signature_len = 0;

    int path_len = snprintf(
        path, sizeof(path), "%s/%s",
        key_directory, QV_MLDSA_PRIVATE_KEY_FILE
    );
    if (path_len < 0 || (size_t)path_len >= sizeof(path))
        return 0;

    file = fopen(path, "rb");
    if (!file)
        goto cleanup;

    if (fseek(file, 0, SEEK_END) != 0)
        goto cleanup;

    long file_size = ftell(file);
    if (file_size <= 0)
        goto cleanup;

    envelope_len = (size_t)file_size;

    if (fseek(file, 0, SEEK_SET) != 0)
        goto cleanup;

    envelope = OPENSSL_malloc(envelope_len);
    if (!envelope)
        goto cleanup;

    if (fread(envelope, 1, envelope_len, file) != envelope_len)
        goto cleanup;

    if (fclose(file) != 0) {
        file = NULL;
        goto cleanup;
    }
    file = NULL;

    key = qv_decrypt_private_key(
        envelope, envelope_len, password, password_len
    );
    if (!key || !EVP_PKEY_is_a(key, "ML-DSA-65"))
        goto cleanup;

    ctx = EVP_MD_CTX_new();
    if (!ctx ||
        EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) <= 0)
        goto cleanup;

    const uint8_t *message = data ? data : (const uint8_t *)"";

    if (EVP_DigestSign(ctx, NULL, &length, message, data_len) <= 0)
        goto cleanup;

    buffer = OPENSSL_malloc(length);
    if (!buffer)
        goto cleanup;

    if (EVP_DigestSign(ctx, buffer, &length, message, data_len) <= 0)
        goto cleanup;

    *signature = buffer;
    *signature_len = length;
    buffer = NULL;
    result = 1;

cleanup:
    if (file)
        fclose(file);
    OPENSSL_clear_free(envelope, envelope_len);
    OPENSSL_clear_free(buffer, length);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return result;
}

int qv_verify_signature(const char *key_directory,
                        const unsigned char *data, size_t data_len,
                        const unsigned char *signature, size_t signature_len)
{
    char path[4096];
    FILE *file = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    int result = 0;

    if (!key_directory || !*key_directory || (!data && data_len != 0) ||
        !signature || signature_len == 0)
        return 0;


    int path_len = snprintf(path, sizeof(path), "%s/mldsa_public.pem", key_directory);
    if (path_len < 0 || (size_t)path_len >= sizeof(path))
        return 0;

    file = fopen(path, "rb");
    if (!file) goto cleanup;

    key = PEM_read_PUBKEY(file, NULL, NULL, NULL);
    if (!key || !EVP_PKEY_is_a(key, "ML-DSA-65")) goto cleanup;

    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) <= 0)
        goto cleanup;

    result = EVP_DigestVerify(ctx, signature, signature_len,
                              data ? data : (const unsigned char *)"", data_len) == 1;

cleanup:
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (file) fclose(file);
    return result;
}
