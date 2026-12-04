# QuantumVault – Development Log

This log records milestones reflected in the repository Git history and
the current implementation.

## Milestone 1 – Repository Setup

Commit: `c7b76e3` – Initial commit

- Started the QuantumVault repository.

## Milestone 2 – Project Structure and Documentation

Commit: `9eb157c` – Add QuantumVault project documentation and structure

- Added the initial project documentation and directory structure.

## Milestone 3 – Rust/FUSE Filesystem Starter

Commit: `b01cbbd` – Add Rust FUSE filesystem starter

- Established the Rust FUSE filesystem project.

## Milestone 4 – Writable FUSE Filesystem

Commit: `6a50dbc` – Implement writable FUSE filesystem with file resizing

- Implemented basic writable virtual-file operations.
- Added file resizing support.

## Milestone 5 – C Cryptography Demonstrations

Commit: `c3cc0a4` – Add ML-KEM-768 and AES-256-GCM C demonstrations

- Added ML-KEM-768 key establishment demonstration.
- Added AES-256-GCM encryption and decryption demonstration.

## Milestone 6 – Generated Binary Exclusion

Commit: `5331ebd` – Ignore generated QuantumVault C binaries

- Updated Git ignore rules for generated executables.

## Milestone 7 – Integrated Cryptographic Demonstration

Commit: `244ce8d` – Integrate ML-KEM, HKDF and AES-GCM encryption

- Combined ML-KEM-768, HKDF-SHA256 and AES-256-GCM.
- Demonstrated authenticated encryption and tamper rejection.

## Milestone 8 – Documentation and Reusable Cryptographic Library

Commits:
- `ef2575a` – Add QuantumVault project documentation and update README
- `2ff3cf0` – Add reusable ML-KEM and AES-GCM crypto library

- Expanded project documentation.
- Added reusable cryptographic library functionality.

## Milestone 9 – Rust/C Encrypted FUSE Storage

Commit: `005166d` – Implement Rust-C encrypted FUSE storage

- Connected Rust and C cryptographic functionality through FFI.
- Added encrypted storage integration.

## Milestone 10 – ML-DSA Signed Vault Storage

Commit: `83a7641` – Add ML-DSA signed vault storage

- Added digital signing and signature verification.
- Added signed encrypted-file handling.

## Milestone 11 – Sensitive Memory Handling

Commit: `9014afe` – Implement locked memory for cryptographic secrets

- Added protected handling for sensitive cryptographic data.

## Milestone 12 – Vault Initialization and Key Generation

Commit: `0ae5d80` – Add QuantumVault initialization and keygen CLI

- Added vault initialization and key-generation CLI functionality.

## Milestone 13 – Password-Protected Key Storage

Commits:
- `1702e0b` – Add password-protected private key storage foundation
- `195cb41` – Add password-protected PQC private key encryption

- Added password-protected private-key storage functionality.

## Milestone 14 – Password-Protected Storage Integration

Commit: `0f3f062` – Integrate password-protected storage with QuantumVault CLI

- Integrated password-protected storage functionality with the CLI.

## Milestone 15 – Automated Security Tests

Commit: `d0c2b2f` – Add automated encrypted storage security tests

- Added tests for storage round-trip, permissions, wrong passwords,
  tampering and invalid file contents.

## Milestone 16 – Storage and FUSE Test Documentation

Commit: `6455ce7` – Document encrypted storage and FUSE test results

- Recorded encrypted storage and filesystem test results.

## Milestone 17 – Rust Formatting

Commit: `6b30cf8` – Apply Rust formatting across FUSE storage modules

- Applied consistent Rust formatting to the FFI, filesystem and storage modules.

## Milestone 18 – Repeated-Save Regression Test

Commit: `e83380b` – Test encrypted storage repeated-save replacement

- Added a regression test verifying that a later save replaces earlier contents.

## Milestone 19 – Legacy-File Migration Regression Test

Commit: `ea9f975` – Test migration of legacy encrypted storage files

- Added a test for loading an older encrypted file and migrating it to
  the signed-file format.

## Milestone 20 – In-Memory FUSE File Timestamps (Pending Commit)

- Added in-memory access, modification and change timestamp tracking.
- Updated FUSE lookup and attribute retrieval to return stored timestamps.
- Updated read, write, resize and create operations to maintain timestamps.
- Added tests for explicit timestamp preservation and current-time resolution.
- Timestamp metadata is currently in memory and is not persisted across restarts.

## Current Validation Status

The latest recorded Rust test run completed with:

- 9 tests passed.
- 0 tests failed.
- Rust formatting applied before the test run.

The Git branch `garima11` was confirmed synchronized with `origin/garima11`
after the latest implementation commits.

## Record-Keeping Note

This log describes repository milestones and tested functionality.
It does not assign unverified dates or claim production readiness.
