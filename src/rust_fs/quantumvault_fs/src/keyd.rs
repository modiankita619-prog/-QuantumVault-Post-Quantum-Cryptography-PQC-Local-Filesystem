use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use zeroize::Zeroizing;

use crate::ffi;

const MAX_PASSWORD_LEN: usize = 1024;
const SOCKET_NAME: &str = "keyd.sock";

fn socket_path(vault: &Path) -> PathBuf {
    vault.join(SOCKET_NAME)
}

fn generate_keys(keys: &Path, password: &[u8]) -> Result<(), String> {
    let names = [
        "private.pem",
        "public.pem",
        "mldsa_private.pem",
        "mldsa_public.pem",
        "oqs_private.qvpk",
        "oqs_public.bin",
        "oqs_mldsa_private.qvpk",
        "oqs_mldsa_public.bin",
    ];

    if names.iter().any(|name| keys.join(name).exists()) {
        return Err("Key files already exist; refusing to overwrite".into());
    }

    ffi::generate_keypair(keys, password)?;

    if let Err(error) = ffi::generate_signing_keypair(keys, password) {
        for name in ["private.pem", "public.pem"] {
            let _ = fs::remove_file(keys.join(name));
        }
        return Err(error);
    }

    if let Err(error) = ffi::oqs_generate_all_keypairs(keys, password) {
        // OQS generation manages its own rollback.
        // Remove only the legacy key files created by this operation.
        for name in [
            "private.pem",
            "public.pem",
            "mldsa_private.pem",
            "mldsa_public.pem",
        ] {
            let _ = fs::remove_file(keys.join(name));
        }
        return Err(error);
    }

    Ok(())
}

fn handle_client(stream: &mut UnixStream, keys: &Path) -> Result<bool, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;

    let mut command = [0u8; 1];
    stream.read_exact(&mut command).map_err(|e| e.to_string())?;

    match command[0] {
        1 => {
            let mut length_bytes = [0u8; 4];
            stream
                .read_exact(&mut length_bytes)
                .map_err(|e| e.to_string())?;

            let length = u32::from_be_bytes(length_bytes) as usize;

            if length == 0 || length > MAX_PASSWORD_LEN {
                stream.write_all(&[1]).map_err(|e| e.to_string())?;
                return Ok(false);
            }

            let mut password = Zeroizing::new(vec![0u8; length]);
            stream
                .read_exact(password.as_mut_slice())
                .map_err(|e| e.to_string())?;

            let result = generate_keys(keys, password.as_slice());
            stream
                .write_all(&[u8::from(result.is_err())])
                .map_err(|e| e.to_string())?;

            if let Err(error) = result {
                eprintln!("Key generation request failed: {error}");
            }

            Ok(false)
        }
        2 => {
            stream.write_all(&[0]).map_err(|e| e.to_string())?;
            Ok(true)
        }
        _ => {
            stream.write_all(&[1]).map_err(|e| e.to_string())?;
            Ok(false)
        }
    }
}

pub fn run_daemon(vault: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(vault).map_err(|e| e.to_string())?;

    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("Vault directory must be a real directory owned by the current user".into());
    }

    fs::set_permissions(vault, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    let keys = vault.join("keys");
    let key_metadata = fs::symlink_metadata(&keys).map_err(|e| e.to_string())?;

    if !key_metadata.is_dir()
        || key_metadata.file_type().is_symlink()
        || key_metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("Keys directory must exist and belong to the current user".into());
    }

    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    let path = socket_path(vault);

    if fs::symlink_metadata(&path).is_ok() {
        return Err("Daemon socket already exists; check whether the daemon is running".into());
    }

    let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;

    if let Err(error) = fs::set_permissions(&path, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(&path);
        return Err(error.to_string());
    }

    println!("QuantumVault Key Management Daemon listening.");
    println!("Socket: {}", path.display());
    println!("Use keyd-keygen to request key generation.");
    println!("Use keyd-stop to stop the daemon.");

    for connection in listener.incoming() {
        match connection {
            Ok(mut stream) => match handle_client(&mut stream, &keys) {
                Ok(true) => break,
                Ok(false) => {}
                Err(error) => eprintln!("Daemon request error: {error}"),
            },
            Err(error) => eprintln!("Socket connection error: {error}"),
        }
    }

    drop(listener);
    fs::remove_file(&path).map_err(|e| e.to_string())?;

    println!("QuantumVault Key Management Daemon stopped.");
    Ok(())
}

fn send_command(vault: &Path, command: u8) -> Result<UnixStream, String> {
    let mut stream = UnixStream::connect(socket_path(vault))
        .map_err(|e| format!("Cannot connect to daemon: {e}"))?;

    stream.write_all(&[command]).map_err(|e| e.to_string())?;
    Ok(stream)
}

fn read_status(stream: &mut UnixStream) -> Result<(), String> {
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).map_err(|e| e.to_string())?;

    if status[0] == 0 {
        Ok(())
    } else {
        Err("Daemon rejected the request; check its terminal for details".into())
    }
}

pub fn request_keygen(vault: &Path, password: &[u8]) -> Result<(), String> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err("Password length must be between 1 and 1024 bytes".into());
    }

    let mut stream = send_command(vault, 1)?;
    let length = (password.len() as u32).to_be_bytes();

    stream.write_all(&length).map_err(|e| e.to_string())?;
    stream.write_all(password).map_err(|e| e.to_string())?;
    read_status(&mut stream)
}

pub fn request_stop(vault: &Path) -> Result<(), String> {
    let mut stream = send_command(vault, 2)?;
    read_status(&mut stream)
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
    const TEST_PASSWORD: &[u8] = b"QuantumVault-Test-Password-2026";

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "quantumvault-keyd-test-{}-{id}",
                std::process::id()
            ));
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

    #[test]
    fn daemon_generates_all_legacy_and_oqs_keypairs() {
        let temporary = TestDirectory::new();
        let keys = temporary.path();

        generate_keys(keys, TEST_PASSWORD)
            .expect("Daemon key generation should generate all key pairs");

        for name in [
            "private.pem",
            "public.pem",
            "mldsa_private.pem",
            "mldsa_public.pem",
            "oqs_private.qvpk",
            "oqs_public.bin",
            "oqs_mldsa_private.qvpk",
            "oqs_mldsa_public.bin",
        ] {
            assert!(
                keys.join(name).is_file(),
                "Expected key file was not created: {name}"
            );
        }
    }

    #[test]
    fn daemon_refuses_to_overwrite_existing_oqs_keys() {
        let temporary = TestDirectory::new();
        let keys = temporary.path();
        let existing = keys.join("oqs_private.qvpk");

        fs::write(&existing, b"preserve-existing-key")
            .expect("Could not create existing key fixture");

        assert!(
            generate_keys(keys, TEST_PASSWORD).is_err(),
            "Daemon should refuse to overwrite existing OQS keys"
        );

        assert_eq!(
            fs::read(&existing).expect("Could not read existing key"),
            b"preserve-existing-key"
        );

        for name in [
            "private.pem",
            "public.pem",
            "mldsa_private.pem",
            "mldsa_public.pem",
            "oqs_public.bin",
            "oqs_mldsa_private.qvpk",
            "oqs_mldsa_public.bin",
        ] {
            assert!(
                !keys.join(name).exists(),
                "Unexpected key file created after overwrite refusal: {name}"
            );
        }
    }
}
