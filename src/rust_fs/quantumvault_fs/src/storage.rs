use crate::ffi;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::Zeroizing;

const SIGNED_MAGIC: &[u8; 4] = b"QVS1";
const HEADER_LEN: usize = 8;
static TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

pub struct EncryptedStorage {
    data_path: PathBuf,
    key_path: PathBuf,
    password: Zeroizing<Vec<u8>>,
}

impl EncryptedStorage {
    pub fn new(base: PathBuf, password: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        Ok(Self {
            data_path: base.join("data/hello.txt.qvlt"),
            key_path: base.join("keys"),
            password,
        })
    }

    pub fn load(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if !self.data_path.exists() {
            return Ok(Zeroizing::new(Vec::new()));
        }

        let stored = fs::read(&self.data_path).map_err(|e| e.to_string())?;

        // Support older encrypted files. AES-GCM authentication must succeed
        // before the plaintext is migrated into the signed format.
        if stored.starts_with(b"QVLT") {
            let plaintext = ffi::decrypt(&self.key_path, self.password.as_slice(), &stored)?;
            self.save(&plaintext)?;
            return Ok(plaintext);
        }

        if stored.len() < HEADER_LEN || &stored[..4] != SIGNED_MAGIC {
            return Err("Invalid QuantumVault signed-file format".to_string());
        }

        let signature_len = u32::from_be_bytes(
            stored[4..8]
                .try_into()
                .map_err(|_| "Invalid signature length".to_string())?,
        ) as usize;

        let signature_end = HEADER_LEN
            .checked_add(signature_len)
            .ok_or("Invalid signature length")?;

        if signature_len == 0 || signature_end >= stored.len() {
            return Err("Invalid signed-file contents".to_string());
        }

        let signature = &stored[HEADER_LEN..signature_end];
        let encrypted = &stored[signature_end..];

        // Never decrypt unless the ML-DSA signature is valid.
        ffi::verify_signature(&self.key_path, encrypted, signature)?;

        ffi::decrypt(&self.key_path, self.password.as_slice(), encrypted)
    }

    pub fn ensure_initialized(&self) -> Result<(), String> {
        if !self.data_path.exists() {
            self.save(&[])?;
        }
        Ok(())
    }

    pub fn save(&self, plaintext: &[u8]) -> Result<(), String> {
        let encrypted = ffi::encrypt(&self.key_path, plaintext)?;
        let signature = ffi::sign(&self.key_path, self.password.as_slice(), &encrypted)?;

        let signature_len =
            u32::try_from(signature.len()).map_err(|_| "Signature is too large".to_string())?;

        let mut stored = Vec::with_capacity(HEADER_LEN + signature.len() + encrypted.len());

        stored.extend_from_slice(SIGNED_MAGIC);
        stored.extend_from_slice(&signature_len.to_be_bytes());
        stored.extend_from_slice(&signature);
        stored.extend_from_slice(&encrypted);

        let parent = self.data_path.parent().ok_or("Invalid storage path")?;
        let (temporary, mut file) = loop {
            let id = TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let candidate =
                parent.join(format!("hello.txt.qvlt.{}.{}.tmp", std::process::id(), id));

            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(file) => break (candidate, file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.to_string()),
            }
        };

        let result = (|| {
            file.write_all(&stored)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.data_path)?;
            Ok::<(), std::io::Error>(())
        })();

        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }

        result.map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    static TEST_ID: AtomicU64 = AtomicU64::new(0);
    const TEST_PASSWORD: &[u8] = b"QuantumVault-Storage-Test-2026";

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "quantumvault-storage-test-{}-{id}",
                std::process::id()
            ));

            fs::create_dir_all(path.join("data")).expect("Could not create data directory");
            fs::create_dir_all(path.join("keys")).expect("Could not create keys directory");

            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (TestDirectory, EncryptedStorage) {
        let temporary = TestDirectory::new();

        ffi::generate_keypair(&temporary.0.join("keys"), TEST_PASSWORD)
            .expect("ML-KEM key generation failed");

        ffi::generate_signing_keypair(&temporary.0.join("keys"), TEST_PASSWORD)
            .expect("ML-DSA key generation failed");

        let storage =
            EncryptedStorage::new(temporary.0.clone(), Zeroizing::new(TEST_PASSWORD.to_vec()))
                .expect("Storage initialization failed");

        (temporary, storage)
    }

    #[test]
    fn storage_save_load_roundtrip_and_permissions() {
        let (_temporary, storage) = setup();
        let original = b"QuantumVault encrypted storage integration test";

        storage.save(original).expect("Storage save failed");

        let loaded = storage.load().expect("Storage load failed");
        assert_eq!(loaded.as_slice(), original);

        let metadata =
            fs::metadata(&storage.data_path).expect("Could not read encrypted file metadata");

        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        println!("Encrypted storage save/load roundtrip: SUCCESS");
        println!("Encrypted storage file permissions (600): SUCCESS");
    }

    #[test]
    fn storage_repeated_save_replaces_previous_contents() {
        let (_directory, storage) = setup();

        storage.save(b"first version").expect("First save failed");
        storage
            .save(b"updated version")
            .expect("Second save failed");

        assert_eq!(
            storage
                .load()
                .expect("Could not load updated contents")
                .as_slice(),
            b"updated version"
        );
    }

    #[test]
    fn storage_load_migrates_legacy_encrypted_file() {
        let (_directory, storage) = setup();

        let legacy = ffi::encrypt(&storage.key_path, storage.password.as_slice())
            .expect("Legacy encryption failed");
        fs::write(&storage.data_path, &legacy).expect("Could not write legacy file");

        let migrated_plaintext = storage.load().expect("Legacy migration failed");
        let reloaded_plaintext = storage.load().expect("Could not load migrated file");
        assert_eq!(migrated_plaintext.as_slice(), reloaded_plaintext.as_slice());

        let migrated = fs::read(&storage.data_path).expect("Could not read migrated file");
        assert!(migrated.starts_with(SIGNED_MAGIC));
    }

    #[test]
    fn storage_rejects_wrong_password() {
        let (temporary, storage) = setup();
        storage
            .save(b"Password protection test")
            .expect("Storage save failed");

        let wrong_password_storage =
            EncryptedStorage::new(temporary.0.clone(), Zeroizing::new(b"Wrong-Password".to_vec()))
                .expect("Could not initialize wrong-password storage");

        assert!(
            wrong_password_storage.load().is_err(),
            "Storage unexpectedly loaded with a wrong password"
        );

        println!("Encrypted storage wrong-password rejection: SUCCESS");
    }

    #[test]
    fn storage_rejects_tampering_and_invalid_header() {
        let (_temporary, storage) = setup();
        storage
            .save(b"Tamper detection test")
            .expect("Storage save failed");

        let mut stored = fs::read(&storage.data_path).expect("Could not read stored file");

        let last = stored.len() - 1;
        stored[last] ^= 1;

        fs::write(&storage.data_path, &stored).expect("Could not write tampered file");

        assert!(
            storage.load().is_err(),
            "Tampered storage data was incorrectly accepted"
        );

        fs::write(&storage.data_path, b"INVALID").expect("Could not write invalid header");

        assert!(
            storage.load().is_err(),
            "Invalid storage header was incorrectly accepted"
        );

        println!("Encrypted storage tamper detection: SUCCESS");
        println!("Invalid storage header rejection: SUCCESS");
    }
}
