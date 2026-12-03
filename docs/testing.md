# QuantumVault – Testing and Results

## 1. Testing Environment

- Operating system: Kali Linux under WSL2
- Compiler: GCC
- Cryptographic library: OpenSSL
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

## 5. Encrypted Storage Tests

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

## 6. FUSE Filesystem Integration Test

Test objective: Verify encrypted storage through the mounted FUSE filesystem.

Operations tested:
- Initializing an isolated test vault
- Generating ML-KEM and ML-DSA key pairs
- Mounting the filesystem
- Listing the mounted directory
- Writing to `hello.txt`
- Reading file content
- Unmounting the filesystem
- Remounting the filesystem
- Reading the previously written content after remounting

Recorded test message:

`QuantumVault FUSE write test - Thursday`

Recorded results:
- FUSE mount: SUCCESS
- File write and read: SUCCESS
- Unmount and remount: SUCCESS
- Content persistence after remount: SUCCESS
- Encrypted backing file creation: SUCCESS
- Backing file permissions (0600): SUCCESS

Testing was performed in an isolated temporary vault, not the original
user vault.

## 7. Test Scope and Limitations

The tests demonstrate:
- Individual cryptographic operations.
- Rust-to-C cryptographic integration.
- Password-protected private-key operations.
- ML-DSA signature verification and tamper detection.
- Automated encrypted-storage tests.
- Writable FUSE integration with encrypted backing storage.
- Persistence across unmounting and remounting.

These tests do not establish:
- Production-level security or performance.
- Resistance to all filesystem attacks.
- Crash recovery and concurrent-write safety.
- Comprehensive security auditing.
- Production readiness.

## 8. Overall Result

The C cryptographic implementation, Rust-C FFI integration,
encrypted-storage layer and writable Rust/FUSE prototype have been tested.

The five automated Rust tests passed with zero failures.

Manual FUSE integration testing also demonstrated successful file
operations and persistence across unmounting and remounting.

Further security validation, performance testing and hardening remain
necessary before production use.
