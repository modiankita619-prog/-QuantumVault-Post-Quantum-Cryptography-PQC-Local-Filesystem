use crate::ffi;
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};

const SIGNED_MAGIC: &[u8; 4] = b"QVS1";
const HEADER_LEN: usize = 8;

pub struct EncryptedStorage {
    data_path: PathBuf,
    key_path: PathBuf,
}

impl EncryptedStorage {
    pub fn new() -> Result<Self, String> {
        let home = PathBuf::from(std::env::var("HOME").map_err(|e| e.to_string())?);
        let base = home.join(".quantumvault");

        Ok(Self {
            data_path: base.join("data/hello.txt.qvlt"),
            key_path: base.join("keys"),
        })
    }

    pub fn load(&self) -> Result<Vec<u8>, String> {
        if !self.data_path.exists() {
            return Ok(Vec::new());
        }

        ffi::generate_signing_keypair(&self.key_path)?;

        let stored = fs::read(&self.data_path).map_err(|e| e.to_string())?;

        // Support older encrypted files. AES-GCM authentication must succeed
        // before the plaintext is migrated into the signed format.
        if stored.starts_with(b"QVLT") {
            let plaintext = ffi::decrypt(&self.key_path, &stored)?;
            self.save(&plaintext)?;
            return Ok(plaintext);
        }

        if stored.len() < HEADER_LEN || &stored[..4] != SIGNED_MAGIC {
            return Err("Invalid QuantumVault signed-file format".to_string());
        }

        let signature_len =
            u32::from_be_bytes(stored[4..8].try_into().map_err(|_| {
                "Invalid signature length".to_string()
            })?) as usize;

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

        ffi::decrypt(&self.key_path, encrypted)
    }

    pub fn ensure_initialized(&self) -> Result<(), String> {
        if !self.data_path.exists() {
            self.save(&[])?;
        }
        Ok(())
    }

    pub fn save(&self, plaintext: &[u8]) -> Result<(), String> {
        ffi::generate_signing_keypair(&self.key_path)?;

        let encrypted = ffi::encrypt(&self.key_path, plaintext)?;
        let signature = ffi::sign(&self.key_path, &encrypted)?;

        let signature_len = u32::try_from(signature.len())
            .map_err(|_| "Signature is too large".to_string())?;

        let mut stored = Vec::with_capacity(
            HEADER_LEN + signature.len() + encrypted.len(),
        );

        stored.extend_from_slice(SIGNED_MAGIC);
        stored.extend_from_slice(&signature_len.to_be_bytes());
        stored.extend_from_slice(&signature);
        stored.extend_from_slice(&encrypted);

        let parent = self.data_path.parent().ok_or("Invalid storage path")?;
        let temporary = parent.join(format!(
            "hello.txt.qvlt.{}.tmp",
            std::process::id()
        ));

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;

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
