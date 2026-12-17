# QuantumVault – Rust/FUSE Filesystem

## 1. Overview

QuantumVault includes a writable virtual filesystem developed in Rust
using the `fuser` crate.

The filesystem is integrated with the encrypted storage layer and uses
Rust-C cryptographic integration for OQS-backed file protection.

Source directory:

`src/rust_fs/quantumvault_fs/`

Main source file:

`src/rust_fs/quantumvault_fs/src/main.rs`

## 2. Dependencies

- Rust edition 2024
- fuser 0.18.0
- libc 0.2.191
- liboqs-backed encrypted storage
- Rust-C FFI integration

## 3. Implementation

The filesystem maintains file metadata and content in memory while
mounted. File contents are also saved through the encrypted storage
layer to persistent backing files.

The implementation supports:
- Directory listing.
- File lookup and attribute retrieval.
- File creation.
- File opening and reading.
- File writing and content replacement.
- File resizing.
- Encrypted storage initialization and loading.
- Persistent encrypted writes.

Implemented FUSE operations include:
- lookup()
- getattr()
- readdir()
- setattr()
- open()
- read()
- write()
- create()

The filesystem uses inode-based file tracking and maintains access,
modification and change timestamps.

## 4. Encrypted Storage Integration

The filesystem uses `storage::EncryptedStorage` for file persistence.

During file creation, it initializes the encrypted storage and loads
the stored content.

During writes and file resizing, updated content is saved through the
encrypted storage layer.

The backing storage uses the QVO1 format documented in
`docs/testing.md`.

File content is cached in memory while the filesystem is mounted, but
persistent encrypted backing files allow content to be loaded again
after remounting.

## 5. Mounting and Testing

The filesystem is mounted at a user-provided mount-point path.

An isolated manual end-to-end test was performed using:

- Test vault: `~/quantumvault-fuse-test`
- Mount point: `~/quantumvault-fuse-mount`

The test covered:

1. Initializing an isolated test vault.
2. Generating ML-KEM-768 and ML-DSA-65 key pairs.
3. Mounting the QuantumVault filesystem.
4. Listing the mounted directory.
5. Creating `testfile.txt`.
6. Writing and reading file content.
7. Checking the encrypted backing file and QVO1 header.
8. Unmounting and remounting the filesystem.
9. Reading the original content after remounting.

The recorded test message was:

`QuantumVault FUSE end-to-end test - Garima`

The test results are documented in `docs/testing.md`.

## 6. Current Limitations

- File content is cached in memory while mounted.
- Crash recovery and interrupted-write safety require further validation.
- Concurrent access and write safety require broader testing.
- Metadata and timestamp handling are not fully comprehensive.
- The displayed `setattr()` implementation handles size, access time
  and modification time, but does not apply all other supplied metadata
  timestamps.
- The implementation has not undergone an independent security audit.
- Performance and scalability require further evaluation.

## 7. Future Improvements

- Improve crash recovery and interrupted-write handling.
- Validate concurrent file access and writes.
- Complete filesystem metadata and timestamp support.
- Expand filesystem error handling and security testing.
- Benchmark encrypted storage and filesystem performance.
- Conduct independent security reviews.

## 8. Security Status

QuantumVault demonstrates an integrated encrypted FUSE filesystem
within the documented test scope.

It remains an educational implementation and has not been established
as a production-ready secure filesystem. Further security, reliability
and performance validation is required before production use.
