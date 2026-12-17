# QuantumVault: Post-Quantum Cryptography (PQC) Local Filesystem

## 1. Project Overview

QuantumVault is an educational Linux-based virtual filesystem project that
explores post-quantum cryptography and encrypted file storage.

The system integrates a Rust-based FUSE filesystem with C cryptographic
operations through Rust-C FFI. Files written through the filesystem are
protected using authenticated encryption and stored in encrypted form on
the backing filesystem. Authorized reads retrieve and decrypt the stored
content.

The implementation uses liboqs for post-quantum cryptographic operations
and AES-256-GCM for authenticated file encryption.

## 2. Project Objectives

- Explore post-quantum key establishment using ML-KEM-768 (FIPS 203).
- Explore digital signatures using ML-DSA-65 (FIPS 204).
- Use AES-256-GCM for authenticated file encryption.
- Develop a Linux virtual filesystem using Rust and FUSE.
- Integrate C cryptographic operations with Rust through FFI.
- Implement encrypted persistent file storage.
- Develop password-protected private-key handling and key management.
- Provide command-line functionality for vault operations.

## 3. Technology Stack

- C
- Rust
- OpenSSL
- liboqs 0.16.0
- ML-KEM-768
- ML-DSA-65
- AES-256-GCM
- FUSE
- Linux / Kali Linux under WSL2
- Cargo

## 4. Implemented Features

### 4.1 Cryptographic Component

- liboqs-based ML-KEM-768 key generation and shared-secret operations.
- ML-DSA-65 digital signature generation and verification.
- AES-256-GCM authenticated encryption and decryption.
- Rust-C FFI integration for cryptographic operations.
- Password-protected private-key storage and access.
- Rejection of incorrect passwords and detection of tampered data.
- Secure-memory handling for cryptographic secrets in the implemented
  protected-memory paths.

### 4.2 Encrypted Storage

- Encrypted file saving and loading.
- Authenticated decryption during file reads.
- Wrong-password and tampered-storage-data rejection.
- Storage-header validation using the QVO1 format.
- Persistent encrypted backing files.
- File permission checks for encrypted storage files.

### 4.3 Rust FUSE Filesystem

- Rust-based writable FUSE virtual filesystem.
- Directory listing and file access.
- File creation, writing, reading and replacement.
- Integration with OQS-backed encrypted storage.
- Persistence of file content across unmounting and remounting.

### 4.4 Key Management and Command-Line Functionality

- Vault initialization and key generation.
- Key-management daemon functionality.
- Generation of ML-KEM-768 and ML-DSA-65 key pairs.
- Password-protected private-key operations.
- Checks to prevent overwriting existing key files.

## 5. Testing

The project includes automated Rust tests covering cryptographic integration,
encrypted storage, password handling, tamper detection and key management.

The latest recorded full Rust test suite completed with **19 passed and
0 failed**.

A manual FUSE end-to-end test also demonstrated vault initialization,
key generation, mounting, file creation, writing, reading, encrypted backing
storage, unmounting, remounting and persistence.

See [docs/testing.md](docs/testing.md) for the recorded test scope and results.

## 6. Project Structure

```text
QuantumVault-group/
├── src/
│   ├── c_crypto/
│   └── rust_fs/
├── include/
├── tests/
├── docs/
│   ├── project_architecture.md
│   ├── development_log.md
│   ├── week_1.md
│   ├── week_2.md
│   ├── cryptography.md
│   ├── fuse_filesystem.md
│   ├── testing.md
│   ├── limitations_and_future_work.md
│   └── contributions.md
├── scripts/
└── README.md

## 7. Limitations and Future Work

QuantumVault is an educational project and is not presented as a
production-ready secure filesystem.

Further work is needed in areas including:

- Independent cryptographic and security auditing.
- Crash recovery and concurrent-write safety.
- Filesystem attack resistance and broader threat-model validation.
- Performance and scalability benchmarking.
- Additional error-handling and operational hardening.
- Further validation of secure-memory handling across all code paths.

See [docs/limitations_and_future_work.md](docs/limitations_and_future_work.md)
for further details.

## 8. Project Status

The project has progressed from separate cryptographic and filesystem
prototypes to an integrated implementation with liboqs-backed cryptographic
operations, Rust-C FFI, encrypted persistent storage and a writable FUSE
filesystem.

The documented tests demonstrate the implemented functionality at their
stated scope. They do not establish production-level security or readiness.
