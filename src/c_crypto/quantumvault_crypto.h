#ifndef QUANTUMVAULT_CRYPTO_H
#define QUANTUMVAULT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

int qv_generate_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
);

int qv_generate_signing_keypair(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len
);

int qv_sign_data(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t **signature,
    size_t *signature_len
);

int qv_verify_signature(
    const char *key_directory,
    const uint8_t *data,
    size_t data_len,
    const uint8_t *signature,
    size_t signature_len
);

int qv_encrypt_file(
    const char *key_directory,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **encrypted,
    size_t *encrypted_len
);

int qv_decrypt_file(
    const char *key_directory,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *encrypted,
    size_t encrypted_len,
    uint8_t **plaintext,
    size_t *plaintext_len
);

void qv_free_buffer(uint8_t *buffer, size_t buffer_len);

#endif
