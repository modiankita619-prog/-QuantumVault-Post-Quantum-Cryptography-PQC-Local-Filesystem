# QuantumVault – Project Architecture

## 1. Project Overview

QuantumVault is an educational Linux-based encrypted virtual filesystem
project integrating post-quantum cryptography with a writable Rust/FUSE
filesystem.

The implementation connects Rust filesystem operations to C cryptographic
operations through Rust-C FFI. File contents are protected using
authenticated encryption and stored in encrypted persistent backing files.

The project uses liboqs for post-quantum cryptographic operations and
AES-256-GCM for authenticated file encryption.

## 2. Implemented Architecture

The implemented data flow includes:

1. A user accesses a file through the mounted QuantumVault filesystem.
2. The Rust FUSE filesystem receives a file operation.
3. The encrypted storage layer processes file content.
4. Cryptographic operations are invoked through the Rust-C integration.
5. Encrypted content is saved to persistent backing storage.
6. On a read request, stored content is loaded and authenticated.
7. Authorized content is decrypted and returned through the filesystem.

The documented manual end-to-end test demonstrates file creation,
writing, reading and persistence across unmounting and remounting.

## 3. Current Components

### 3.1 C Cryptographic Component

Location: `src/c_crypto/`

The C cryptographic implementation includes:

- liboqs-based ML-KEM-768 key generation and shared-secret operations.
- ML-DSA-65 key generation, signing and signature verification.
- AES-256-GCM authenticated encryption and decryption.
- Cryptographic operations exposed for Rust integration.
- Protected-memory handling in the implemented secure-memory paths.

OpenSSL is also used for supporting cryptographic functionality.

### 3.2 Rust/Cryptographic FFI Integration

The Rust application communicates with the C cryptographic component
through the Foreign Function Interface (FFI).

The integration supports cryptographic operations used by the encrypted
storage implementation.

### 3.3 Rust/FUSE Filesystem

Location: `src/rust_fs/quantumvault_fs/`

The Rust application uses:

- `fuser` for the FUSE interface.
- `libc` for Linux system functions.
- `storage::EncryptedStorage` for encrypted file persistence.
- In-memory file content and metadata caching while mounted.

Implemented operations include file lookup, attribute retrieval,
directory listing, opening, reading, writing, creation and resizing.

File content is saved through the encrypted storage layer and can be
loaded again after remounting.

### 3.4 Encrypted Storage and Key Management

The encrypted storage layer supports:

- Encrypted file saving and loading.
- Authenticated decryption.
- QVO1 storage-format validation.
- Password-protected private-key operations.
- Persistent cryptographic key files.
- Vault initialization and key generation.

The key-management daemon supports generation of the legacy and OQS
key pairs and checks for existing key files before generation.

## 4. Cryptographic Design

### ML-KEM-768

ML-KEM-768, standardized in FIPS 203, is integrated through liboqs for
post-quantum key establishment and shared-secret operations.

### HKDF-SHA256

HKDF-SHA256 is used in the supporting cryptographic implementation for
key derivation.

### AES-256-GCM

AES-256-GCM provides authenticated encryption for file content in the
encrypted storage implementation. Authentication checks reject
tampered encrypted data.

### ML-DSA-65

ML-DSA-65, standardized in FIPS 204, is integrated through liboqs for
post-quantum digital signatures. The implementation supports key
generation, signing and signature verification within the documented
test scope.

## 5. Technology Stack

- Languages: C and Rust
- Post-quantum cryptography: liboqs 0.16.0
- Key establishment: ML-KEM-768
- Digital signatures: ML-DSA-65
- Supporting cryptographic APIs: OpenSSL EVP and EVP_KDF
- Key derivation: HKDF-SHA256
- Authenticated encryption: AES-256-GCM
- Filesystem interface: FUSE through the Rust `fuser` crate
- Rust-C integration: FFI
- Operating environment: Kali Linux under WSL2

## 6. Current Limitations

- File content is cached in memory while mounted, with encrypted
  persistent backing storage.
- Crash recovery and interrupted-write safety require further validation.
- Concurrent access and write safety need broader testing.
- Filesystem metadata and timestamp handling are not fully comprehensive.
- Key lifecycle, recovery and secure-memory handling need further review.
- The implementation has not undergone an independent security audit.
- The project remains educational and is not established as production-ready.

## 7. Testing References

Automated cryptographic, FFI, encrypted-storage and key-management tests
are documented in `docs/testing.md`.

The manual FUSE end-to-end test covers vault initialization, key
generation, mounting, file operations, encrypted backing storage and
persistence across remounting.

The documented Rust test suite result is 19 passed and 0 failed.

These results demonstrate the tested functionality within the recorded
scope; they do not establish production-level security.
