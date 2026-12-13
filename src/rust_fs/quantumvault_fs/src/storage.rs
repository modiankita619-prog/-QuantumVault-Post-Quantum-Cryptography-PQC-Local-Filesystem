use crate::ffi;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use zeroize::Zeroizing;

const SIGNED_MAGIC: &[u8; 4] = b"QVS1";
const OQS_SIGNED_MAGIC: &[u8; 4] = b"QVO1";
const HEADER_LEN: usize = 8;
static TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

pub struct EncryptedStorage {
    data_path: PathBuf,
    key_path: PathBuf,
    password: Zeroizing<Vec<u8>>,
}

impl EncryptedStorage {
    pub fn new(base: PathBuf, password: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        Self::for_file(base, "hello.txt", password)
    }

    pub fn for_file(
        base: PathBuf,
        file_name: &str,
        password: Zeroizing<Vec<u8>>,
    ) -> Result<Self, String> {
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.len() > 255
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains('\0')
        {
            return Err("Invalid vault filename".to_string());
        }

        let data_path = if file_name == "hello.txt" {
            base.join("data/hello.txt.qvlt")
        } else {
            let encoded_name = file_name
                .as_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();

            base.join("data").join(format!("{encoded_name}.qvlt"))
        };

        Ok(Self {
            data_path,
            key_path: base.join("keys"),
            password,
        })
    }

    pub fn list_files(base: &Path) -> Result<Vec<String>, String> {
        let data_dir = base.join("data");
        let entries = match fs::read_dir(&data_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error.to_string()),
        };

        let mut names = Vec::new();

        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;

            // Ignore symlinks, directories, and temporary files.
            if !entry
                .file_type()
                .map_err(|error| error.to_string())?
                .is_file()
            {
                continue;
            }

            let Some(stored_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };

            if stored_name == "hello.txt.qvlt" {
                names.push("hello.txt".to_string());
                continue;
            }

            let Some(encoded) = stored_name.strip_suffix(".qvlt") else {
                continue;
            };

            if encoded.is_empty()
                || encoded.len() % 2 != 0
                || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                continue;
            }

            let decoded: Result<Vec<u8>, _> = encoded
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| {
                    let pair = std::str::from_utf8(pair).map_err(|_| "Invalid encoded filename")?;
                    u8::from_str_radix(pair, 16).map_err(|_| "Invalid encoded filename")
                })
                .collect();

            let Ok(bytes) = decoded else {
                continue;
            };

            let Ok(name) = String::from_utf8(bytes) else {
                continue;
            };

            if name.is_empty()
                || name == "."
                || name == ".."
                || name == "hello.txt"
                || name.len() > 255
                || name.contains('/')
                || name.contains('\\')
                || name.contains('\0')
            {
                continue;
            }

            names.push(name);
        }

        names.sort();
        names.dedup();
        Ok(names)
    }

    pub fn load(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if !self.data_path.exists() {
            return Ok(Zeroizing::new(Vec::new()));
        }

        let stored = fs::read(&self.data_path).map_err(|e| e.to_string())?;

        // Migrate legacy unsigned encrypted files after authenticated decryption.
        if stored.starts_with(b"QVLT") {
            if stored.len() < 5 {
                return Err("Invalid encrypted-file header".into());
            }

            let plaintext = match stored[4] {
                1 => ffi::decrypt(&self.key_path, self.password.as_slice(), &stored)?,
                2 => ffi::oqs_decrypt(&self.key_path, self.password.as_slice(), &stored)?,
                _ => return Err("Unsupported encrypted-file version".into()),
            };

            self.save(&plaintext)?;
            return Ok(plaintext);
        }

        if stored.len() < HEADER_LEN {
            return Err("Invalid QuantumVault signed-file format".into());
        }

        let magic = &stored[..4];
        let is_legacy = magic == SIGNED_MAGIC;
        let is_oqs = magic == OQS_SIGNED_MAGIC;

        if !is_legacy && !is_oqs {
            return Err("Invalid QuantumVault signed-file format".into());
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

        // Verify the signature before attempting decryption.
        if is_legacy {
            ffi::verify_signature(&self.key_path, encrypted, signature)?;
            ffi::decrypt(&self.key_path, self.password.as_slice(), encrypted)
        } else {
            ffi::oqs_verify_signature(&self.key_path, encrypted, signature)?;
            ffi::oqs_decrypt(&self.key_path, self.password.as_slice(), encrypted)
        }
    }

    pub fn ensure_initialized(&self) -> Result<(), String> {
        if !self.data_path.exists() {
            self.save(&[])?;
        }
        Ok(())
    }

    pub fn save(&self, plaintext: &[u8]) -> Result<(), String> {
        let encrypted = ffi::oqs_encrypt(&self.key_path, plaintext)?;
        let signature = ffi::oqs_sign(&self.key_path, self.password.as_slice(), &encrypted)?;

        let signature_len =
            u32::try_from(signature.len()).map_err(|_| "Signature is too large".to_string())?;

        let mut stored = Vec::with_capacity(HEADER_LEN + signature.len() + encrypted.len());

        stored.extend_from_slice(OQS_SIGNED_MAGIC);
        stored.extend_from_slice(&signature_len.to_be_bytes());
        stored.extend_from_slice(&signature);
        stored.extend_from_slice(&encrypted);

        let parent = self.data_path.parent().ok_or("Invalid storage path")?;
        let (temporary, mut file) = loop {
            let id = TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let stored_name = self
                .data_path
                .file_name()
                .ok_or("Invalid storage filename")?
                .to_string_lossy();

            let candidate =
                parent.join(format!("{}.{}.{}.tmp", stored_name, std::process::id(), id));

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
            fs::File::open(parent)?.sync_all()?;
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

        ffi::oqs_generate_all_keypairs(&temporary.0.join("keys"), TEST_PASSWORD)
            .expect("OQS key generation failed");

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
    fn storage_empty_file_roundtrip() {
        let (_directory, storage) = setup();

        storage.save(b"").expect("Could not save empty content");

        let stored = fs::read(&storage.data_path).expect("Could not read encrypted empty file");
        assert!(stored.starts_with(OQS_SIGNED_MAGIC));

        let loaded = storage.load().expect("Could not load empty content");
        assert!(
            loaded.is_empty(),
            "Empty content changed during encryption/decryption"
        );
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

        let original = b"Legacy OpenSSL encrypted file migration test";

        let legacy = ffi::encrypt(&storage.key_path, original).expect("Legacy encryption failed");
        fs::write(&storage.data_path, &legacy).expect("Could not write legacy file");

        let migrated_plaintext = storage.load().expect("Legacy migration failed");
        assert_eq!(migrated_plaintext.as_slice(), original);

        let reloaded_plaintext = storage.load().expect("Could not load migrated file");
        assert_eq!(reloaded_plaintext.as_slice(), original);

        let migrated = fs::read(&storage.data_path).expect("Could not read migrated file");
        assert!(migrated.starts_with(OQS_SIGNED_MAGIC));
    }

    #[test]
    fn storage_rejects_wrong_password() {
        let (temporary, storage) = setup();
        storage
            .save(b"Password protection test")
            .expect("Storage save failed");

        let wrong_password_storage = EncryptedStorage::new(
            temporary.0.clone(),
            Zeroizing::new(b"Wrong-Password".to_vec()),
        )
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

    #[test]
    fn storage_uses_separate_paths_for_different_files() {
        let (temporary, hello) = setup();

        let notes = EncryptedStorage::for_file(
            temporary.0.clone(),
            "notes.txt",
            Zeroizing::new(TEST_PASSWORD.to_vec()),
        )
        .expect("Could not initialize notes.txt storage");

        assert_eq!(hello.data_path, temporary.0.join("data/hello.txt.qvlt"));
        assert_ne!(hello.data_path, notes.data_path);

        hello.save(b"Hello file").expect("Could not save hello.txt");
        notes.save(b"Notes file").expect("Could not save notes.txt");

        assert_eq!(hello.load().unwrap().as_slice(), b"Hello file");
        assert_eq!(notes.load().unwrap().as_slice(), b"Notes file");
    }

    #[test]
    fn storage_discovers_valid_files_and_ignores_temporary_entries() {
        let temporary = TestDirectory::new();
        let data = temporary.0.join("data");

        fs::write(data.join("hello.txt.qvlt"), b"legacy").unwrap();

        let encoded_notes = "notes.txt"
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        fs::write(data.join(format!("{encoded_notes}.qvlt")), b"notes").unwrap();
        fs::write(data.join("temporary.qvlt.123.0.tmp"), b"temporary").unwrap();
        fs::write(data.join("not-hex.qvlt"), b"invalid").unwrap();
        fs::create_dir(data.join("directory.qvlt")).unwrap();

        let files = EncryptedStorage::list_files(&temporary.0).expect("File discovery failed");

        assert_eq!(
            files,
            vec!["hello.txt".to_string(), "notes.txt".to_string()]
        );
    }

    #[test]
    fn storage_rejects_invalid_filenames() {
        let temporary = TestDirectory::new();

        for name in [
            "",
            ".",
            "..",
            "../secret.txt",
            "folder/file.txt",
            "folder\\file.txt",
        ] {
            let result = EncryptedStorage::for_file(
                temporary.0.clone(),
                name,
                Zeroizing::new(TEST_PASSWORD.to_vec()),
            );

            assert!(result.is_err(), "Unsafe filename was accepted: {name:?}");
        }
    }
}
