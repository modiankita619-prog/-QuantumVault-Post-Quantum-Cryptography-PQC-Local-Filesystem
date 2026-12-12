use std::{ffi::CString, os::raw::c_char, path::Path, ptr, slice};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn qv_generate_keypair(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
    ) -> i32;
    fn qv_generate_signing_keypair(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
    ) -> i32;

    fn qv_sign_data(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
        data: *const u8,
        data_len: usize,
        signature: *mut *mut u8,
        signature_len: *mut usize,
    ) -> i32;

    fn qv_verify_signature(
        key_directory: *const c_char,
        data: *const u8,
        data_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> i32;

    fn qv_encrypt_file(
        key_directory: *const c_char,
        plaintext: *const u8,
        plaintext_len: usize,
        encrypted: *mut *mut u8,
        encrypted_len: *mut usize,
    ) -> i32;

    fn qv_decrypt_file(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
        encrypted: *const u8,
        encrypted_len: usize,
        plaintext: *mut *mut u8,
        plaintext_len: *mut usize,
    ) -> i32;

    fn qv_free_buffer(buffer: *mut u8, buffer_len: usize);

    fn qv_oqs_generate_keypair(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
    ) -> i32;
    fn qv_oqs_generate_signing_keypair(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
    ) -> i32;
    fn qv_oqs_sign_data(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
        data: *const u8,
        data_len: usize,
        signature: *mut *mut u8,
        signature_len: *mut usize,
    ) -> i32;
    fn qv_oqs_verify_signature(
        key_directory: *const c_char,
        data: *const u8,
        data_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> i32;
    fn qv_oqs_encrypt_file(
        key_directory: *const c_char,
        plaintext: *const u8,
        plaintext_len: usize,
        encrypted: *mut *mut u8,
        encrypted_len: *mut usize,
    ) -> i32;
    fn qv_oqs_decrypt_file(
        key_directory: *const c_char,
        password: *const u8,
        password_len: usize,
        encrypted: *const u8,
        encrypted_len: usize,
        plaintext: *mut *mut u8,
        plaintext_len: *mut usize,
    ) -> i32;
    fn qv_oqs_free_buffer(buffer: *mut u8, buffer_len: usize);
}

// Separate liboqs-backed post-quantum API.
pub fn oqs_generate_keypair(key_directory: &Path, password: &[u8]) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;
    let result =
        unsafe { qv_oqs_generate_keypair(directory.as_ptr(), password.as_ptr(), password.len()) };
    if result == 1 {
        Ok(())
    } else {
        Err("ML-KEM-768 key generation failed".into())
    }
}

pub fn oqs_generate_signing_keypair(key_directory: &Path, password: &[u8]) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;
    let result = unsafe {
        qv_oqs_generate_signing_keypair(directory.as_ptr(), password.as_ptr(), password.len())
    };
    if result == 1 {
        Ok(())
    } else {
        Err("ML-DSA-65 key generation failed".into())
    }
}

pub fn oqs_generate_all_keypairs(key_directory: &Path, password: &[u8]) -> Result<(), String> {
    let key_files = [
        "oqs_private.qvpk",
        "oqs_public.bin",
        "oqs_mldsa_private.qvpk",
        "oqs_mldsa_public.bin",
    ];

    // Refuse to overwrite any existing OQS key file.
    if key_files
        .iter()
        .any(|name| key_directory.join(name).exists())
    {
        return Err("OQS key files already exist; refusing to overwrite".into());
    }

    // Generate the ML-KEM-768 encryption key pair.
    oqs_generate_keypair(key_directory, password)?;

    // Generate the ML-DSA-65 signing key pair.
    if let Err(error) = oqs_generate_signing_keypair(key_directory, password) {
        // Roll back the ML-KEM files created by this operation.
        for name in ["oqs_private.qvpk", "oqs_public.bin"] {
            let _ = std::fs::remove_file(key_directory.join(name));
        }

        return Err(error);
    }

    Ok(())
}

pub fn oqs_sign(key_directory: &Path, password: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut signature = ptr::null_mut();
    let mut signature_len = 0usize;
    let result = unsafe {
        qv_oqs_sign_data(
            directory.as_ptr(),
            password.as_ptr(),
            password.len(),
            data.as_ptr(),
            data.len(),
            &mut signature,
            &mut signature_len,
        )
    };
    if result != 1 || signature.is_null() {
        return Err("ML-DSA-65 signing failed".into());
    }
    let bytes = unsafe {
        let bytes = slice::from_raw_parts(signature, signature_len).to_vec();
        qv_oqs_free_buffer(signature, signature_len);
        bytes
    };
    Ok(bytes)
}

pub fn oqs_verify_signature(
    key_directory: &Path,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;
    let result = unsafe {
        qv_oqs_verify_signature(
            directory.as_ptr(),
            data.as_ptr(),
            data.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };
    if result == 1 {
        Ok(())
    } else {
        Err("ML-DSA-65 signature verification failed".into())
    }
}

pub fn oqs_encrypt(key_directory: &Path, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0usize;
    let result = unsafe {
        qv_oqs_encrypt_file(
            directory.as_ptr(),
            plaintext.as_ptr(),
            plaintext.len(),
            &mut output,
            &mut output_len,
        )
    };
    if result != 1 || output.is_null() {
        return Err("ML-KEM-768 file encryption failed".into());
    }
    let bytes = unsafe {
        let bytes = slice::from_raw_parts(output, output_len).to_vec();
        qv_oqs_free_buffer(output, output_len);
        bytes
    };
    Ok(bytes)
}

pub fn oqs_decrypt(
    key_directory: &Path,
    password: &[u8],
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0usize;
    let result = unsafe {
        qv_oqs_decrypt_file(
            directory.as_ptr(),
            password.as_ptr(),
            password.len(),
            encrypted.as_ptr(),
            encrypted.len(),
            &mut output,
            &mut output_len,
        )
    };
    if result != 1 || output.is_null() {
        return Err("ML-KEM-768 file decryption or authentication failed".into());
    }
    let bytes = unsafe {
        let bytes = slice::from_raw_parts(output, output_len).to_vec();
        qv_oqs_free_buffer(output, output_len);
        bytes
    };
    Ok(Zeroizing::new(bytes))
}

fn key_directory_cstring(path: &Path) -> Result<CString, String> {
    CString::new(
        path.to_str()
            .ok_or("Key directory path is not valid UTF-8")?,
    )
    .map_err(|_| "Key directory path contains a null byte".to_string())
}

pub fn generate_keypair(key_directory: &Path, password: &[u8]) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;

    let result =
        unsafe { qv_generate_keypair(directory.as_ptr(), password.as_ptr(), password.len()) };

    if result == 1 {
        Ok(())
    } else {
        Err("ML-KEM key generation failed".to_string())
    }
}

pub fn generate_signing_keypair(key_directory: &Path, password: &[u8]) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;
    let result = unsafe {
        qv_generate_signing_keypair(directory.as_ptr(), password.as_ptr(), password.len())
    };

    if result == 1 {
        Ok(())
    } else {
        Err("ML-DSA signing key generation or validation failed".to_string())
    }
}

pub fn sign(key_directory: &Path, password: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut signature = ptr::null_mut();
    let mut signature_len = 0usize;

    let result = unsafe {
        qv_sign_data(
            directory.as_ptr(),
            password.as_ptr(),
            password.len(),
            data.as_ptr(),
            data.len(),
            &mut signature,
            &mut signature_len,
        )
    };

    if result != 1 || signature.is_null() {
        return Err("ML-DSA signing failed".to_string());
    }

    let signed = unsafe {
        let bytes = slice::from_raw_parts(signature, signature_len).to_vec();
        qv_free_buffer(signature, signature_len);
        bytes
    };

    Ok(signed)
}

pub fn verify_signature(key_directory: &Path, data: &[u8], signature: &[u8]) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;

    let result = unsafe {
        qv_verify_signature(
            directory.as_ptr(),
            data.as_ptr(),
            data.len(),
            signature.as_ptr(),
            signature.len(),
        )
    };

    if result == 1 {
        Ok(())
    } else {
        Err("ML-DSA signature verification failed".to_string())
    }
}

pub fn encrypt(key_directory: &Path, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0usize;

    let result = unsafe {
        qv_encrypt_file(
            directory.as_ptr(),
            plaintext.as_ptr(),
            plaintext.len(),
            &mut output,
            &mut output_len,
        )
    };

    if result != 1 || output.is_null() {
        return Err("File encryption failed".to_string());
    }

    let encrypted = unsafe {
        let data = slice::from_raw_parts(output, output_len).to_vec();
        qv_free_buffer(output, output_len);
        data
    };

    Ok(encrypted)
}

pub fn decrypt(
    key_directory: &Path,
    password: &[u8],
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0usize;

    let result = unsafe {
        qv_decrypt_file(
            directory.as_ptr(),
            password.as_ptr(),
            password.len(),
            encrypted.as_ptr(),
            encrypted.len(),
            &mut output,
            &mut output_len,
        )
    };

    if result != 1 || output.is_null() {
        return Err("File decryption or authentication failed".to_string());
    }

    let plaintext = unsafe {
        let data = slice::from_raw_parts(output, output_len).to_vec();
        qv_free_buffer(output, output_len);
        data
    };

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static TEST_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("quantumvault-ffi-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("Could not create temporary test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const TEST_PASSWORD: &[u8] = b"QuantumVault-Test-Password-2026";

    #[test]
    fn rust_c_encryption_roundtrip_and_wrong_password() {
        let temporary = TestDirectory::new();
        let key_directory = temporary.path();

        generate_keypair(key_directory, TEST_PASSWORD).expect("ML-KEM key generation failed");

        let original = b"QuantumVault Rust-C FFI integration test";

        let encrypted = encrypt(key_directory, original).expect("Encryption through C failed");

        assert_ne!(encrypted, original);

        let decrypted = decrypt(key_directory, TEST_PASSWORD, &encrypted)
            .expect("Decryption with correct password failed");

        assert_eq!(decrypted.as_slice(), original);

        assert!(
            decrypt(key_directory, b"Wrong-Password", &encrypted).is_err(),
            "Decryption unexpectedly succeeded with a wrong password"
        );

        println!("ML-KEM password-protected encryption roundtrip: SUCCESS");
        println!("Wrong-password rejection: SUCCESS");
    }

    #[test]
    fn mldsa_signature_and_tamper_detection() {
        let temporary = TestDirectory::new();
        let key_directory = temporary.path();

        generate_signing_keypair(key_directory, TEST_PASSWORD)
            .expect("ML-DSA signing keypair generation failed");

        let message = b"QuantumVault ML-DSA password protection test";

        let signature = sign(key_directory, TEST_PASSWORD, message).expect("ML-DSA signing failed");

        assert!(!signature.is_empty());

        verify_signature(key_directory, message, &signature)
            .expect("Valid ML-DSA signature was rejected");

        assert!(
            sign(key_directory, b"Wrong-Password", message).is_err(),
            "Signing unexpectedly succeeded with a wrong password"
        );

        let mut tampered_message = message.to_vec();
        tampered_message[0] ^= 1;

        assert!(
            verify_signature(key_directory, &tampered_message, &signature).is_err(),
            "Tampered data was incorrectly accepted"
        );

        println!("ML-DSA password-protected signing: SUCCESS");
        println!("Signature tamper detection: SUCCESS");
    }

    #[test]
    fn oqs_generate_all_keypairs_refuses_existing_files() {
        let temporary = TestDirectory::new();
        let key_directory = temporary.path();

        let existing_file = key_directory.join("oqs_private.qvpk");
        std::fs::write(&existing_file, b"existing-key-data")
            .expect("Could not create existing test key");

        let result = oqs_generate_all_keypairs(key_directory, TEST_PASSWORD);

        assert!(
            result.is_err(),
            "Combined OQS key generation overwrote an existing key"
        );

        let contents =
            std::fs::read(&existing_file).expect("Existing test key was unexpectedly removed");

        assert_eq!(
            contents, b"existing-key-data",
            "Existing key contents were modified"
        );

        assert!(!key_directory.join("oqs_public.bin").exists());
        assert!(!key_directory.join("oqs_mldsa_private.qvpk").exists());
        assert!(!key_directory.join("oqs_mldsa_public.bin").exists());
    }
    #[test]
    fn oqs_mlkem_encryption_roundtrip_and_security_checks() {
        let temporary = TestDirectory::new();
        let key_directory = temporary.path();

        oqs_generate_keypair(key_directory, TEST_PASSWORD)
            .expect("ML-KEM-768 key generation failed");

        let original = b"QuantumVault liboqs Rust-C integration test";
        let encrypted = oqs_encrypt(key_directory, original).expect("liboqs encryption failed");

        assert_ne!(encrypted, original);

        let decrypted = oqs_decrypt(key_directory, TEST_PASSWORD, &encrypted)
            .expect("liboqs decryption failed");
        assert_eq!(decrypted.as_slice(), original);

        assert!(
            oqs_decrypt(key_directory, b"Wrong-Password", &encrypted).is_err(),
            "liboqs decryption accepted a wrong password"
        );

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;

        assert!(
            oqs_decrypt(key_directory, TEST_PASSWORD, &tampered).is_err(),
            "liboqs decryption accepted tampered ciphertext"
        );
    }

    #[test]
    fn oqs_mldsa_signature_and_tamper_detection() {
        let temporary = TestDirectory::new();
        let key_directory = temporary.path();

        oqs_generate_signing_keypair(key_directory, TEST_PASSWORD)
            .expect("ML-DSA-65 key generation failed");

        let message = b"QuantumVault liboqs ML-DSA integration test";
        let signature =
            oqs_sign(key_directory, TEST_PASSWORD, message).expect("ML-DSA-65 signing failed");

        assert!(!signature.is_empty());

        oqs_verify_signature(key_directory, message, &signature)
            .expect("Valid ML-DSA-65 signature was rejected");

        assert!(
            oqs_sign(key_directory, b"Wrong-Password", message).is_err(),
            "ML-DSA signing accepted a wrong password"
        );

        let mut tampered_message = message.to_vec();
        tampered_message[0] ^= 1;

        assert!(
            oqs_verify_signature(key_directory, &tampered_message, &signature).is_err(),
            "ML-DSA verification accepted modified data"
        );
    }

    #[test]
    fn key_directory_rejects_null_byte() {
        let invalid_path = Path::new("quantumvault\0keys");
        let result = key_directory_cstring(invalid_path);
        assert!(
            result.is_err(),
            "Key directory containing a null byte was accepted"
        );
    }
}
