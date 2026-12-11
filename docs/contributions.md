# QuantumVault – Individual Contributions

## 1. Contributor

Name: Garima Verma

Project: QuantumVault – Post-Quantum Cryptography (PQC) Local Filesystem

Working branch: `garima11`

## 2. Development Contributions

### A. Cryptographic Implementation

- Worked on C-based ML-KEM-768 key establishment using OpenSSL.
- Implemented and tested AES-256-GCM encryption and decryption.
- Integrated ML-KEM-768, HKDF-SHA256 and AES-256-GCM.
- Developed reusable cryptographic library functionality.
- Integrated the C cryptographic engine with Rust through FFI.
- Implemented ML-DSA signing and signature verification.
- Tested signature verification and tamper detection.

### A1. liboqs Post-Quantum Cryptography Integration

- Installed and configured liboqs 0.16.0 in the Kali WSL2 environment.
- Implemented a liboqs-based C cryptographic backend.
- Integrated ML-KEM-768 and ML-DSA-65 operations.
- Integrated the liboqs C implementation with Rust through FFI.
- Added Rust integration tests for ML-KEM encryption/decryption,
  wrong-password rejection and ciphertext tampering.
- Added Rust integration tests for ML-DSA signing, verification,
  wrong-password rejection and message tampering.
- Committed and pushed the integration as `dcb8c93`.

### B. Rust/FUSE Filesystem

- Developed a Rust-based virtual filesystem using the FUSE interface.
- Implemented lookup, attribute retrieval, directory listing, file opening, reading, writing, creation and resizing operations.
- Integrated encrypted storage with the filesystem.
- Implemented persistent encrypted file save and load operations.
- Added in-memory file access, modification and change timestamp handling.
- Added signed-file validation before decryption.
- Added support for migration from the older QVLT encrypted-file format.

### C. Key Management and Security

- Implemented vault initialization and key-generation CLI functionality.
- Worked on password-protected private-key storage and encryption.
- Used zeroizing buffers for sensitive password and secret data.
- Implemented restrictive permissions for encrypted storage files.
- Added automated tests for wrong passwords, tampering and invalid storage contents.

### D. Testing and Validation

The latest full Rust test suite completed with:

- 16 tests passed.
- 0 tests failed.

The test coverage includes:
- C/Rust cryptographic operations and encryption/decryption roundtrips.
- ML-KEM-768 encryption and decryption through liboqs FFI.
- ML-DSA-65 signing, verification and tamper detection.
- Wrong-password rejection.
- Encrypted storage save/load and file permissions.
- Repeated-save replacement and legacy encrypted-file migration.
- Storage tampering and invalid-header rejection.

Earlier manual FUSE integration testing demonstrated file operations
and persistence across unmounting and remounting. End-to-end validation
of the new liboqs backend through mounted FUSE remains pending.

### E. Documentation and Repository Management

- Maintained the README and project architecture documentation.
- Prepared Week 1 and Week 2 progress records.
- Maintained cryptography, FUSE, testing and development documentation.
- Recorded project limitations and future work.
- Maintained the `garima11` Git branch and pushed implementation and documentation commits.
- Configured SSH-based Git commit signing.

## 3. Remaining Work and Limitations

Further development and validation should follow the requirements in
`docs/limitations_and_future_work.md`.

The current implementation is a prototype. Successful unit tests do not
by themselves establish production readiness or a complete security audit.

## 4. Contribution Summary

The recorded work covers post-quantum key establishment, authenticated
encryption, C/Rust integration, a Rust/FUSE filesystem, signed encrypted
storage, password-protected key handling, CLI functionality, automated
tests and project documentation.
