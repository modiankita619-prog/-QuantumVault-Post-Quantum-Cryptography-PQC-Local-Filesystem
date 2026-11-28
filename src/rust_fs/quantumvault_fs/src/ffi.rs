use std::{ffi::CString, os::raw::c_char, path::Path, ptr, slice};

unsafe extern "C" {
    fn qv_generate_keypair(key_directory: *const c_char) -> i32;
    fn qv_generate_signing_keypair(key_directory: *const c_char) -> i32;

    fn qv_sign_data(
        key_directory: *const c_char,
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
        encrypted: *const u8,
        encrypted_len: usize,
        plaintext: *mut *mut u8,
        plaintext_len: *mut usize,
    ) -> i32;

    fn qv_free_buffer(buffer: *mut u8, buffer_len: usize);
}

fn key_directory_cstring(path: &Path) -> Result<CString, String> {
    CString::new(
        path.to_str()
            .ok_or("Key directory path is not valid UTF-8")?,
    )
    .map_err(|_| "Key directory path contains a null byte".to_string())
}

pub fn generate_keypair(key_directory: &Path) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;

    let result = unsafe { qv_generate_keypair(directory.as_ptr()) };

    if result == 1 {
        Ok(())
    } else {
        Err("ML-KEM key generation failed".to_string())
    }
}

pub fn generate_signing_keypair(key_directory: &Path) -> Result<(), String> {
    let directory = key_directory_cstring(key_directory)?;
    let result = unsafe { qv_generate_signing_keypair(directory.as_ptr()) };

    if result == 1 {
        Ok(())
    } else {
        Err("ML-DSA signing key generation or validation failed".to_string())
    }
}

pub fn sign(key_directory: &Path, data: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut signature = ptr::null_mut();
    let mut signature_len = 0usize;

    let result = unsafe {
        qv_sign_data(
            directory.as_ptr(),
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

pub fn verify_signature(
    key_directory: &Path,
    data: &[u8],
    signature: &[u8],
) -> Result<(), String> {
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

pub fn decrypt(key_directory: &Path, encrypted: &[u8]) -> Result<Vec<u8>, String> {
    let directory = key_directory_cstring(key_directory)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0usize;

    let result = unsafe {
        qv_decrypt_file(
            directory.as_ptr(),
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

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rust_c_encryption_roundtrip() {
        let key_directory =
            PathBuf::from(std::env::var("HOME").unwrap()).join(".quantumvault/keys");

        let original = b"QuantumVault Rust-C FFI integration test";

        let encrypted = encrypt(&key_directory, original).expect("Encryption through C failed");

        assert_ne!(encrypted, original);

        let decrypted = decrypt(&key_directory, &encrypted).expect("Decryption through C failed");

        assert_eq!(decrypted, original);

        println!("Rust-C encryption and decryption: SUCCESS");
    }

    #[test]
    fn mldsa_signature_and_tamper_detection() {
        let key_directory =
            PathBuf::from(std::env::var("HOME").unwrap()).join(".quantumvault/keys");

        generate_signing_keypair(&key_directory)
            .expect("ML-DSA signing keypair validation failed");

        let message = b"QuantumVault ML-DSA Week 3 integrity test";

        let signature = sign(&key_directory, message)
            .expect("ML-DSA signing failed");

        assert!(!signature.is_empty());

        verify_signature(&key_directory, message, &signature)
            .expect("Valid ML-DSA signature was rejected");

        let mut tampered_message = message.to_vec();
        tampered_message[0] ^= 1;

        assert!(
            verify_signature(&key_directory, &tampered_message, &signature).is_err(),
            "Tampered data was incorrectly accepted"
        );

        println!("ML-DSA signing and tamper detection: SUCCESS");
    }
}
