mod ffi;
mod secure;
mod sign;
mod vaultfs;

use fuser::MountOption;
use secure::SecretBuf;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const MIN_PASSWORD_LEN: usize = 8;
const KEY_MAGIC: &[u8] = b"QVK1";

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    process::exit(1)
}

fn usage() -> ! {
    eprintln!(
        "QuantumVault (Week 4)\n\n\
         usage:\n  \
         quantumvault init <vault_dir>              create a vault and set the master password\n  \
         quantumvault mount <vault_dir> <mountpoint>   unlock the keys and mount the vault\n  \
         quantumvault unmount <mountpoint>          unmount and wipe the keys from memory\n  \
         quantumvault verify <vault_dir>            check every stored file's signature (no password needed)\n  \
         quantumvault status <vault_dir>            show how the vault is protected\n  \
         quantumvault change-password <vault_dir>   re-protect the keys with a new master password\n\n\
         legacy commands (unprotected key folders, used by the Week 2 and 3 test scripts):\n  \
         quantumvault keygen <keydir>\n  \
         quantumvault mount <keydir> <backing_dir> <mountpoint>\n  \
         quantumvault verify <keydir> <backing_dir>"
    );
    process::exit(2)
}

// ---------------------------------------------------------------- file helpers

fn keys_dir(vault: &str) -> PathBuf {
    Path::new(vault).join("keys")
}

fn data_dir(vault: &str) -> PathBuf {
    Path::new(vault).join("data")
}

fn read_file(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| die(&format!("cannot read {name}: {e}")))
}

fn write_new(path: &Path, data: &[u8], mode: u32) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    f.write_all(data)
        .unwrap_or_else(|e| die(&format!("write failed: {e}")));
}

/// Write `data` next to `path` as `<path>.new` and return that temporary path.
fn stage_file(path: &Path, data: &[u8], mode: u32) -> PathBuf {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .unwrap_or_else(|e| die(&format!("{}: {e}", tmp.display())));
    f.write_all(data)
        .unwrap_or_else(|e| die(&format!("write failed: {e}")));
    f.sync_all().ok();
    tmp
}

// ---------------------------------------------------------------- passwords and keys

fn ask_new_password(var: &str) -> SecretBuf {
    let p1 = secure::read_password_from(var, "New master password: ").unwrap_or_else(|e| die(&e));
    if p1.len() < MIN_PASSWORD_LEN {
        die(&format!("the password must be at least {MIN_PASSWORD_LEN} characters long"));
    }
    let p2 = secure::read_password_from(var, "Repeat master password: ").unwrap_or_else(|e| die(&e));
    if p1[..] != p2[..] {
        die("the passwords do not match");
    }
    p1
}

/// Ask for the master password and unlock both secret keys into locked memory.
fn unlock_keys(keys: &Path) -> (Vec<u8>, SecretBuf, Vec<u8>, SecretBuf) {
    if !keys.join("pk.bin").exists() {
        die("no vault found here (run: quantumvault init <vault_dir>)");
    }
    let pk = read_file(keys, "pk.bin");
    let sig_pk = read_file(keys, "sig_pk.bin");
    let wsk = read_file(keys, "sk.qvk");
    let wssk = read_file(keys, "sig_sk.qvk");
    let pw = secure::read_password("Master password: ").unwrap_or_else(|e| die(&e));
    let sk = secure::unwrap_key(&wsk, &pw).unwrap_or_else(|e| die(&e));
    let ssk = secure::unwrap_key(&wssk, &pw).unwrap_or_else(|e| die(&e));
    if pk.len() != ffi::pk_len()
        || sk.len() != ffi::sk_len()
        || sig_pk.len() != sign::pk_len()
        || ssk.len() != sign::sk_len()
    {
        die("key files have the wrong size for ML-KEM-768 / ML-DSA-65");
    }
    (pk, sk, sig_pk, ssk)
}

// ---------------------------------------------------------------- commands

fn init(vault: &str) {
    let v = PathBuf::from(vault);
    let keys = keys_dir(vault);
    let data = data_dir(vault);
    if keys.join("pk.bin").exists() {
        die("this vault is already initialised");
    }
    fs::create_dir_all(&keys)
        .unwrap_or_else(|e| die(&format!("cannot create {}: {e}", keys.display())));
    fs::create_dir_all(&data)
        .unwrap_or_else(|e| die(&format!("cannot create {}: {e}", data.display())));
    fs::set_permissions(&v, fs::Permissions::from_mode(0o700)).ok();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).ok();

    println!("Creating a new QuantumVault in {vault}");
    let pw = ask_new_password("QV_PASSWORD");

    println!("Generating ML-KEM-768 (encryption) and ML-DSA-65 (signing) keypairs...");
    let (pk, sk) = ffi::keypair().unwrap_or_else(|e| die(&e));
    let (spk, ssk) = sign::keypair().unwrap_or_else(|e| die(&e));
    let wsk = secure::wrap_key(&sk, &pw).unwrap_or_else(|e| die(&e));
    let wssk = secure::wrap_key(&ssk, &pw).unwrap_or_else(|e| die(&e));

    write_new(&keys.join("pk.bin"), &pk, 0o644);
    write_new(&keys.join("sig_pk.bin"), &spk, 0o644);
    write_new(&keys.join("sk.qvk"), &wsk, 0o600);
    write_new(&keys.join("sig_sk.qvk"), &wssk, 0o600);

    println!("Vault ready. The secret keys are protected by your master password.");
    println!("Next: quantumvault mount {vault} <mountpoint>");
}

fn run_mount(
    backing: &Path,
    mountpoint: &str,
    pk: Vec<u8>,
    sk: SecretBuf,
    sig_pk: Vec<u8>,
    sig_sk: SecretBuf,
) {
    fs::create_dir_all(backing).unwrap_or_else(|e| die(&format!("cannot create backing dir: {e}")));
    fs::create_dir_all(mountpoint).unwrap_or_else(|e| die(&format!("cannot create mountpoint: {e}")));

    if sk.is_locked() && sig_sk.is_locked() {
        println!("Secret keys are held in locked memory (mlock): they cannot be swapped to disk.");
    } else {
        eprintln!("warning: could not lock key memory (RLIMIT_MEMLOCK too low?). Keys may be swappable. Try: ulimit -l");
    }

    let vault = vaultfs::VaultFs::new(backing.to_path_buf(), pk, sk, sig_pk, sig_sk);
    let opts = [
        MountOption::FSName("quantumvault".into()),
        MountOption::DefaultPermissions,
    ];
    println!("Mounted at {mountpoint}. Unmount with: quantumvault unmount {mountpoint}");
    match fuser::mount2(vault, mountpoint, &opts) {
        Ok(()) => println!("Unmounted. Secret keys wiped from memory."),
        Err(e) => die(&format!("mount failed: {e}")),
    }
}

fn mount_vault(vault: &str, mountpoint: &str) {
    let keys = keys_dir(vault);
    let (pk, sk, sig_pk, sig_sk) = unlock_keys(&keys);
    run_mount(&data_dir(vault), mountpoint, pk, sk, sig_pk, sig_sk);
}

fn unmount(mountpoint: &str) {
    match Command::new("fusermount3").arg("-u").arg(mountpoint).status() {
        Ok(s) if s.success() => println!("Unmounted {mountpoint}"),
        Ok(_) => die("fusermount3 failed (is it mounted?)"),
        Err(e) => die(&format!("cannot run fusermount3: {e}")),
    }
}

/// Check every stored file's signature without mounting. Returns true if all are valid.
fn verify_dir(keydir: &Path, backing: &Path) -> bool {
    let sig_pk = read_file(keydir, "sig_pk.bin");
    let rd = fs::read_dir(backing)
        .unwrap_or_else(|e| die(&format!("cannot read {}: {e}", backing.display())));
    let mut names: Vec<String> = Vec::new();
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if let Some(base) = fname.strip_suffix(".qv") {
            if !base.is_empty() {
                names.push(base.to_string());
            }
        }
    }
    names.sort();

    let mut all_ok = true;
    for name in &names {
        let path = backing.join(format!("{name}.qv"));
        let ok = match fs::read(&path) {
            Ok(file) => match sign::split_sealed(&file) {
                Some((blob, sig)) => {
                    sign::verify(&sig_pk, &sign::signed_message(name, blob), sig)
                }
                None => false,
            },
            Err(_) => false,
        };
        println!("{} {}", if ok { "OK  " } else { "FAIL" }, name);
        if !ok {
            all_ok = false;
        }
    }
    println!("{} file(s) checked", names.len());
    all_ok
}

fn status(vault: &str) {
    let keys = keys_dir(vault);
    let data = data_dir(vault);
    if !keys.join("pk.bin").exists() {
        die("no vault found here (run: quantumvault init <vault_dir>)");
    }
    let protected = |f: &str| {
        fs::read(keys.join(f))
            .map(|b| b.starts_with(KEY_MAGIC))
            .unwrap_or(false)
    };
    let label = |p: bool| if p { "protected by master password" } else { "NOT PROTECTED" };
    let count = fs::read_dir(&data)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".qv"))
                .count()
        })
        .unwrap_or(0);
    println!("Vault          : {vault}");
    println!("Encryption     : ML-KEM-768 + AES-256-GCM");
    println!("Signatures     : ML-DSA-65");
    println!("Encryption key : {}", label(protected("sk.qvk")));
    println!("Signing key    : {}", label(protected("sig_sk.qvk")));
    println!("Stored files   : {count}");
}

fn change_password(vault: &str) {
    let keys = keys_dir(vault);
    if !keys.join("sk.qvk").exists() {
        die("no vault found here (run: quantumvault init <vault_dir>)");
    }
    let wsk = read_file(&keys, "sk.qvk");
    let wssk = read_file(&keys, "sig_sk.qvk");
    let old = secure::read_password("Current master password: ").unwrap_or_else(|e| die(&e));
    let sk = secure::unwrap_key(&wsk, &old).unwrap_or_else(|e| die(&e));
    let ssk = secure::unwrap_key(&wssk, &old).unwrap_or_else(|e| die(&e));

    let newpw = ask_new_password("QV_NEW_PASSWORD");
    let nsk = secure::wrap_key(&sk, &newpw).unwrap_or_else(|e| die(&e));
    let nssk = secure::wrap_key(&ssk, &newpw).unwrap_or_else(|e| die(&e));

    // Stage both new files first, then rename both, so the keys are never half-changed.
    let t1 = stage_file(&keys.join("sk.qvk"), &nsk, 0o600);
    let t2 = stage_file(&keys.join("sig_sk.qvk"), &nssk, 0o600);
    fs::rename(&t1, keys.join("sk.qvk")).unwrap_or_else(|e| die(&format!("rename failed: {e}")));
    fs::rename(&t2, keys.join("sig_sk.qvk")).unwrap_or_else(|e| die(&format!("rename failed: {e}")));
    println!("Master password changed.");
}

// ---------------------------------------------------------------- legacy commands (Week 2 and 3)

fn keygen_legacy(dir: &str) {
    let dir = PathBuf::from(dir);
    fs::create_dir_all(&dir).expect("cannot create key dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok();
    let (pk, sk) = ffi::keypair().unwrap_or_else(|e| die(&e));
    let (spk, ssk) = sign::keypair().unwrap_or_else(|e| die(&e));
    write_new(&dir.join("pk.bin"), &pk, 0o644);
    write_new(&dir.join("sk.bin"), &sk, 0o600);
    write_new(&dir.join("sig_pk.bin"), &spk, 0o644);
    write_new(&dir.join("sig_sk.bin"), &ssk, 0o600);
    println!(
        "Generated ML-KEM-768 (encryption) and ML-DSA-65 (signing) keypairs in {} (UNPROTECTED legacy format; use init for a password-protected vault)",
        dir.display()
    );
}

fn mount_legacy(keydir: &str, backing: &str, mountpoint: &str) {
    let kd = PathBuf::from(keydir);
    let pk = read_file(&kd, "pk.bin");
    let sk = SecretBuf::from_vec(read_file(&kd, "sk.bin"));
    let sig_pk = read_file(&kd, "sig_pk.bin");
    let sig_sk = SecretBuf::from_vec(read_file(&kd, "sig_sk.bin"));
    if pk.len() != ffi::pk_len()
        || sk.len() != ffi::sk_len()
        || sig_pk.len() != sign::pk_len()
        || sig_sk.len() != sign::sk_len()
    {
        die("key files have the wrong size for ML-KEM-768 / ML-DSA-65");
    }
    run_mount(Path::new(backing), mountpoint, pk, sk, sig_pk, sig_sk);
}

// ---------------------------------------------------------------- main

fn main() {
    if !secure::harden_process() {
        eprintln!("warning: could not disable core dumps");
    }
    let a: Vec<String> = env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("init") if a.len() == 3 => init(&a[2]),
        Some("mount") if a.len() == 4 => mount_vault(&a[2], &a[3]),
        Some("unmount") if a.len() == 3 => unmount(&a[2]),
        Some("verify") if a.len() == 3 => {
            if !verify_dir(&keys_dir(&a[2]), &data_dir(&a[2])) {
                process::exit(1);
            }
        }
        Some("status") if a.len() == 3 => status(&a[2]),
        Some("change-password") if a.len() == 3 => change_password(&a[2]),
        // legacy commands from Weeks 2 and 3
        Some("keygen") if a.len() == 3 => keygen_legacy(&a[2]),
        Some("mount") if a.len() == 5 => mount_legacy(&a[2], &a[3], &a[4]),
        Some("verify") if a.len() == 4 => {
            if !verify_dir(Path::new(&a[2]), Path::new(&a[3])) {
                process::exit(1);
            }
        }
        _ => usage(),
    }
}
