# QuantumVault – Testing and Results

## 1. Testing Environment

- Operating system: Kali Linux under WSL2
- Compiler: GCC
- Cryptographic libraries: OpenSSL and liboqs 0.16.0
- Programming languages: C and Rust
- Filesystem interface: FUSE
- Rust test framework: Cargo

## 2. ML-KEM-768 Test

Test objective: Verify post-quantum shared-secret establishment.

Operations tested:
- Key generation
- Encapsulation
- Decapsulation
- Shared-secret comparison

Recorded result: All operations completed successfully.

## 3. AES-256-GCM Test

Test objective: Verify authenticated encryption and decryption.

Operations tested:
- Random key generation
- Random nonce generation
- Encryption
- Decryption
- Authentication verification

Recorded result: Encryption and decryption succeeded, and the original
message was recovered.

## 4. Integrated Cryptography and Rust-C FFI Tests

Test objective: Verify integration between Rust and the C cryptographic
implementation.

Operations tested:
- ML-KEM-768 key generation
- Password-protected private-key encryption
- Encryption and decryption through Rust-C FFI
- Correct-password decryption
- Wrong-password rejection
- ML-DSA signing and signature verification
- Wrong-password signing rejection
- Tampered-message detection

Recorded automated results:
- Rust-C encryption roundtrip: PASS
- Wrong-password decryption rejection: PASS
- ML-DSA signing and verification: PASS
- Wrong-password signing rejection: PASS
- Signature tamper detection: PASS

## 5. liboqs Post-Quantum Cryptography Tests

Test objective: Verify the liboqs-based post-quantum cryptographic
implementation and its integration with Rust through FFI.

Algorithms and components:
- ML-KEM-768 for post-quantum key establishment.
- ML-DSA-65 for digital signatures.
- AES-256-GCM for authenticated file encryption.
- Rust FFI wrappers for the liboqs C implementation.

Automated Rust integration tests:
- ML-KEM encryption and decryption roundtrip: PASS
- Wrong-password rejection: PASS
- Tampered ciphertext rejection: PASS
- ML-DSA signing and signature verification: PASS
- Wrong-password signing rejection: PASS
- Tampered-message rejection: PASS

The liboqs integration tests passed as part of the full Rust test suite.
The latest full Rust test suite completed with 19 passed and 0 failed.

The liboqs-backed encrypted storage was also exercised through the mounted
FUSE filesystem in the manual end-to-end test documented in Section 7.

## 6. Encrypted Storage Tests

Test objective: Verify the Rust encrypted-storage implementation.

Automated operations tested:
- Saving and loading file content
- Correct-password decryption
- Wrong-password rejection
- Tampered storage data rejection
- Invalid storage header rejection
- Encrypted storage file permission check

Recorded result:
- Save/load roundtrip: PASS
- Wrong-password rejection: PASS
- Tamper detection: PASS
- Invalid header rejection: PASS
- File permissions (0600): PASS

## 7. FUSE Filesystem Integration Test

Test objective: Verify OQS-backed encrypted storage through the mounted
FUSE filesystem.

Test environment:
- Kali Linux under WSL2
- Isolated test vault: `~/quantumvault-fuse-test`
- Mountpoint: `~/quantumvault-fuse-mount`
- ML-KEM-768 and ML-DSA key pairs generated for the test vault

Operations tested:
- Initializing an isolated test vault
- Generating ML-KEM-768 and ML-DSA key pairs
- Mounting the QuantumVault filesystem
- Listing the mounted directory and initial `hello.txt`
- Creating `testfile.txt` through the mounted filesystem
- Writing and reading file content
- Checking the encrypted backing file
- Verifying the `QVO1` storage header
- Unmounting and remounting the filesystem
- Reading the original file content after remounting

Recorded test message:

`QuantumVault FUSE end-to-end test - Garima`

Recorded results:
- FUSE mount: PASS
- Directory listing: PASS
- File creation and write: PASS
- File read: PASS
- Encrypted backing file creation: PASS
- QVO1 storage header verification: PASS
- Unmount: PASS
- Remount: PASS
- Content persistence after remount: PASS
- Exact plaintext-string search in the backing file: no match

The backing file was stored as
`7465737466696c652e747874.qvlt`, corresponding to the encoded filename
`testfile.txt`. Its observed size was 4515 bytes.

The exact test message was not found by a byte-level string search in
the backing file. This is a limited plaintext-leakage check, not proof
that all possible plaintext fragments are absent.

The test was performed in an isolated test vault, leaving the original
project vault and existing backup files untouched.

## 8. Test Scope and Limitations

The tests demonstrate:
- Individual cryptographic operations.
- Rust-to-C cryptographic integration.
- Password-protected private-key operations.
- ML-DSA signature verification and tamper detection.
- Automated encrypted-storage tests.
- Writable FUSE integration with OQS-backed encrypted storage.
- File persistence across FUSE unmounting and remounting.
- QVO1 storage-header verification and an exact plaintext-string search.

These tests do not establish:
- Production-level security or performance.
- Resistance to all filesystem attacks.
- Crash recovery and concurrent-write safety.
- Comprehensive security auditing.
- Production readiness.

## 9. Overall Result

The OpenSSL-based C cryptographic implementation, liboqs-based C/Rust FFI integration, encrypted-storage layer and writable Rust/FUSE prototype have been tested at their documented test scopes.

The latest full Rust test suite completed with 19 passed and 0 failed.

The latest manual FUSE integration test demonstrated successful file
creation, writing, reading, QVO1 backing-file storage, and persistence across
unmounting and remounting using the OQS-backed storage implementation.

Further security validation, performance testing and hardening remain
necessary before production use.
