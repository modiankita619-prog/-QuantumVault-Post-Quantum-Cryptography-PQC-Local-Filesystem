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

The Rust test suite contains nine tests covering:

- C/Rust encryption and decryption round-trip, including wrong-password rejection.
- ML-DSA signature verification and tamper detection.
- Encrypted storage save/load round-trip and file permissions.
- Repeated-save replacement.
- Legacy encrypted-file migration.
- Storage wrong-password rejection.
- Storage tampering and invalid-header rejection.
- Preservation of explicitly supplied file timestamps.
- Resolution of the current-time timestamp value.

Latest recorded test result: 9 passed, 0 failed.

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
