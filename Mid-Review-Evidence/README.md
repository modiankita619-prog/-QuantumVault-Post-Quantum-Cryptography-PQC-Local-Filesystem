# QuantumVault Mid-Review Evidence

This directory contains practical build and test records from the QuantumVault project.

## Week 1 – Foundation and FUSE

- `Week-1/fuse-build-results.txt`: Rust FUSE application build output.
- `Week-1/fuse-live-test-results.txt`: Initial mounted filesystem and file read/write demonstration.
- `Week-1/mlkem-oqs-test-results.txt`: Standalone liboqs ML-KEM-768 and ML-DSA-65 smoke-test results.

## Week 2 – Cryptographic Integration and Validation

- `Week-2/week-2-summary.txt`: Summary of Week 2 implementation and testing.
- `Week-2/full-rust-test-results.txt`: Rust test-suite output, including encryption, signatures, storage and security checks.
- `Week-2/integrated-crypto-test-results.txt`: Integrated ML-KEM-768, HKDF-SHA256 and AES-256-GCM demonstration, including authentication and tamper detection.

## Evidence scope

The standalone liboqs smoke test is separate from the integrated C crypto demonstration. The integrated demonstration uses the project's OpenSSL-based cryptographic implementation. These records document the specific tests performed; they should not be interpreted as proof of tests that are not included here.
