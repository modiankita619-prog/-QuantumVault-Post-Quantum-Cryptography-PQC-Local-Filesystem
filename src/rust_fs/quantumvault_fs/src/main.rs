mod ffi;
mod keyd;
mod storage;
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    LockOwner, MountOption, OpenFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyEntry, ReplyOpen, ReplyWrite, Request, WriteFlags,
};
use std::{
    collections::HashMap,
    ffi::OsStr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const TTL: Duration = Duration::from_secs(1);
const ROOT: u64 = 1;
const FILE: u64 = 2;

struct FileTimestamps {
    atime: std::time::SystemTime,
    mtime: std::time::SystemTime,
    ctime: std::time::SystemTime,
}

impl FileTimestamps {
    fn new() -> Self {
        let now = std::time::SystemTime::now();
        Self {
            atime: now,
            mtime: now,
            ctime: now,
        }
    }
}

struct QuantumVaultFS {
    state: Mutex<VaultState>,
    base: PathBuf,
    password: Zeroizing<Vec<u8>>,
}

struct VaultFile {
    name: String,
    content: Zeroizing<Vec<u8>>,
    storage: storage::EncryptedStorage,
    timestamps: FileTimestamps,
}

struct VaultState {
    files: HashMap<u64, VaultFile>,
    names: HashMap<String, u64>,
    next_inode: u64,
}

impl QuantumVaultFS {
    fn new(base: PathBuf, password: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        let mut names = storage::EncryptedStorage::list_files(&base)?;

        if !names.iter().any(|name| name == "hello.txt") {
            names.push("hello.txt".to_string());
        }

        names.sort();
        names.dedup();

        let mut files = HashMap::new();
        let mut name_to_inode = HashMap::new();
        let mut next_inode = FILE;

        for name in names {
            let file_storage = storage::EncryptedStorage::for_file(
                base.clone(),
                &name,
                Zeroizing::new(password.to_vec()),
            )?;

            let content = file_storage.load()?;
            let inode = next_inode;

            next_inode = next_inode
                .checked_add(1)
                .ok_or_else(|| "Vault inode limit reached".to_string())?;

            name_to_inode.insert(name.clone(), inode);
            files.insert(
                inode,
                VaultFile {
                    name,
                    content,
                    storage: file_storage,
                    timestamps: FileTimestamps::new(),
                },
            );
        }

        Ok(Self {
            state: Mutex::new(VaultState {
                files,
                names: name_to_inode,
                next_inode,
            }),
            base,
            password,
        })
    }
}

impl Filesystem for QuantumVaultFS {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent != INodeNo(ROOT) {
            reply.error(Errno::ENOENT);
            return;
        }

        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };

        let state = self.state.lock().unwrap();

        let Some(inode) = state.names.get(name) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let Some(file) = state.files.get(inode) else {
            reply.error(Errno::ENOENT);
            return;
        };

        reply.entry(
            &TTL,
            &file_attr(INodeNo(*inode), file.content.len() as u64, &file.timestamps),
            Generation(0),
        );
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino.0 == ROOT {
            reply.attr(&TTL, &directory_attr());
            return;
        }

        let state = self.state.lock().unwrap();

        let Some(file) = state.files.get(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        reply.attr(
            &TTL,
            &file_attr(ino, file.content.len() as u64, &file.timestamps),
        );
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino.0 != ROOT {
            reply.error(Errno::ENOENT);
            return;
        }

        let state = self.state.lock().unwrap();
        let mut entries = vec![
            (ROOT, FileType::Directory, ".".to_string()),
            (ROOT, FileType::Directory, "..".to_string()),
        ];

        let mut files: Vec<_> = state
            .names
            .iter()
            .map(|(name, inode)| (*inode, name.clone()))
            .collect();

        files.sort_by(|a, b| a.1.cmp(&b.1));

        entries.extend(
            files
                .into_iter()
                .map(|(inode, name)| (inode, FileType::RegularFile, name)),
        );

        for (index, (inode, kind, name)) in entries.iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(*inode), (index + 1) as u64, *kind, name) {
                break;
            }
        }

        reply.ok();
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        if ino.0 == ROOT {
            reply.attr(&TTL, &directory_attr());
            return;
        }

        let mut state = self.state.lock().unwrap();

        let Some(file) = state.files.get_mut(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let content_changed = size.is_some();
        let atime_changed = atime.is_some();
        let mtime_changed = mtime.is_some();

        if let Some(new_size) = size {
            let Ok(new_size) = usize::try_from(new_size) else {
                reply.error(Errno::EIO);
                return;
            };

            let mut updated = file.content.clone();
            updated.resize(new_size, 0);

            if file.storage.save(&updated).is_err() {
                reply.error(Errno::EIO);
                return;
            }

            file.content = updated;
        }

        if let Some(value) = atime {
            file.timestamps.atime = resolve_timestamp(value);
        }

        if let Some(value) = mtime {
            file.timestamps.mtime = resolve_timestamp(value);
        } else if content_changed {
            file.timestamps.mtime = std::time::SystemTime::now();
        }

        if content_changed || atime_changed || mtime_changed {
            file.timestamps.ctime = std::time::SystemTime::now();
        }

        reply.attr(
            &TTL,
            &file_attr(ino, file.content.len() as u64, &file.timestamps),
        );
    }

    fn open(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let state = self.state.lock().unwrap();

        if state.files.contains_key(&ino.0) {
            reply.opened(FileHandle(0), FopenFlags::empty());
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let mut state = self.state.lock().unwrap();

        let Some(file) = state.files.get_mut(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        file.timestamps.atime = std::time::SystemTime::now();

        let Ok(start) = usize::try_from(offset) else {
            reply.error(Errno::EIO);
            return;
        };

        if start >= file.content.len() {
            reply.data(&[]);
            return;
        }

        let Some(requested_end) = start.checked_add(size as usize) else {
            reply.error(Errno::EIO);
            return;
        };

        let end = requested_end.min(file.content.len());
        reply.data(&file.content[start..end]);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let mut state = self.state.lock().unwrap();

        let Some(file) = state.files.get_mut(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };

        let Ok(start) = usize::try_from(offset) else {
            reply.error(Errno::EIO);
            return;
        };

        let Some(end) = start.checked_add(data.len()) else {
            reply.error(Errno::EIO);
            return;
        };

        let mut updated = file.content.clone();

        if updated.len() < start {
            updated.resize(start, 0);
        }

        if updated.len() < end {
            updated.resize(end, 0);
        }

        updated[start..end].copy_from_slice(data);

        if let Err(error) = file.storage.save(&updated) {
            eprintln!("QuantumVault FUSE write failed: {error}");
            reply.error(Errno::EIO);
            return;
        }

        file.content = updated;

        let now = std::time::SystemTime::now();
        file.timestamps.mtime = now;
        file.timestamps.ctime = now;

        reply.written(data.len() as u32);
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        if parent.0 != ROOT {
            reply.error(Errno::ENOENT);
            return;
        }

        let Some(name) = name.to_str() else {
            reply.error(Errno::EINVAL);
            return;
        };

        let mut state = self.state.lock().unwrap();

        if state.names.contains_key(name) {
            reply.error(Errno::EEXIST);
            return;
        }

        let file_storage = match storage::EncryptedStorage::for_file(
            self.base.clone(),
            name,
            Zeroizing::new(self.password.to_vec()),
        ) {
            Ok(storage) => storage,
            Err(_) => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        if file_storage.ensure_initialized().is_err() {
            reply.error(Errno::EIO);
            return;
        }

        let content = match file_storage.load() {
            Ok(content) => content,
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };

        let inode = state.next_inode;

        let Some(next_inode) = inode.checked_add(1) else {
            reply.error(Errno::EIO);
            return;
        };

        let timestamps = FileTimestamps::new();
        let attr = file_attr(INodeNo(inode), content.len() as u64, &timestamps);

        state.next_inode = next_inode;
        state.names.insert(name.to_string(), inode);
        state.files.insert(
            inode,
            VaultFile {
                name: name.to_string(),
                content,
                storage: file_storage,
                timestamps,
            },
        );

        reply.created(
            &TTL,
            &attr,
            Generation(0),
            FileHandle(0),
            FopenFlags::empty(),
        );
    }
}

fn resolve_timestamp(value: fuser::TimeOrNow) -> std::time::SystemTime {
    match value {
        fuser::TimeOrNow::SpecificTime(time) => time,
        fuser::TimeOrNow::Now => std::time::SystemTime::now(),
    }
}

fn directory_attr() -> FileAttr {
    FileAttr {
        ino: INodeNo(ROOT),
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

fn file_attr(ino: INodeNo, size: u64, timestamps: &FileTimestamps) -> FileAttr {
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: timestamps.atime,
        mtime: timestamps.mtime,
        ctime: timestamps.ctime,
        crtime: UNIX_EPOCH,
        kind: FileType::RegularFile,
        perm: 0o644,
        nlink: 1,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

fn prompt_vault_password(confirm: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let first = Zeroizing::new(
        rpassword::prompt_password("Enter vault password: ").map_err(|e| e.to_string())?,
    );

    if first.is_empty() {
        return Err("Password cannot be empty".to_string());
    }

    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password("Confirm vault password: ").map_err(|e| e.to_string())?,
        );

        if *first != *second {
            return Err("Passwords do not match".to_string());
        }
    }

    Ok(Zeroizing::new(first.as_bytes().to_vec()))
}

fn run_cli() -> Result<bool, String> {
    let mut args = std::env::args_os().skip(1);
    let Some(command) = args.next() else {
        return Ok(false);
    };

    let command = command.to_string_lossy().to_string();

    if command == "unmount" {
        let mountpoint = args
            .next()
            .ok_or_else(|| "Usage: quantumvault_fs unmount <mountpoint>".to_string())?;

        if args.next().is_some() {
            return Err("Too many arguments".to_string());
        }

        let status = std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(mountpoint)
            .status()
            .map_err(|e| format!("Failed to run fusermount3: {e}"))?;

        if !status.success() {
            return Err("Failed to unmount QuantumVault filesystem".to_string());
        }

        println!("QuantumVault filesystem unmounted successfully.");
        return Ok(true);
    }

    if command == "keyd" || command == "keyd-keygen" || command == "keyd-stop" {
        let directory = args
            .next()
            .map(std::path::PathBuf::from)
            .ok_or_else(|| format!("Usage: quantumvault_fs {} <vault-directory>", command))?;

        if args.next().is_some() {
            return Err("Too many arguments".to_string());
        }

        match command.as_str() {
            "keyd" => keyd::run_daemon(&directory)?,
            "keyd-keygen" => {
                let password = prompt_vault_password(true)?;
                keyd::request_keygen(&directory, password.as_slice())?;
                println!("ML-KEM-768 key pair generated.");
                println!("ML-DSA key pair generated.");
                println!("Key generation completed through the QuantumVault daemon.");
            }
            "keyd-stop" => {
                keyd::request_stop(&directory)?;
                println!("QuantumVault Key Management Daemon stopped.");
            }
            _ => unreachable!(),
        }

        return Ok(true);
    }

    if command != "init" && command != "keygen" {
        return Ok(false);
    }

    let directory = args
        .next()
        .map(std::path::PathBuf::from)
        .ok_or_else(|| format!("Usage: quantumvault_fs {} <vault-directory>", command))?;

    if args.next().is_some() {
        return Err("Too many arguments".to_string());
    }

    let keys = directory.join("keys");
    let data = directory.join("data");

    std::fs::create_dir_all(&keys).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;

    if command == "init" {
        println!(
            "QuantumVault directories initialized at {}",
            directory.display()
        );
        return Ok(true);
    }

    let key_files = [
        "private.pem",
        "public.pem",
        "mldsa_private.pem",
        "mldsa_public.pem",
        "oqs_private.qvpk",
        "oqs_public.bin",
        "oqs_mldsa_private.qvpk",
        "oqs_mldsa_public.bin",
    ];

    if key_files.iter().any(|name| keys.join(name).exists()) {
        return Err("Key files already exist. Refusing to overwrite them.".to_string());
    }

    let password = prompt_vault_password(true)?;
    ffi::generate_keypair(&keys, password.as_slice())?;

    if let Err(error) = ffi::generate_signing_keypair(&keys, password.as_slice()) {
        for name in ["private.pem", "public.pem"] {
            let _ = std::fs::remove_file(keys.join(name));
        }
        return Err(error);
    }

    if let Err(error) = ffi::oqs_generate_all_keypairs(&keys, password.as_slice()) {
        for name in [
            "private.pem",
            "public.pem",
            "mldsa_private.pem",
            "mldsa_public.pem",
        ] {
            let _ = std::fs::remove_file(keys.join(name));
        }
        return Err(error);
    }

    println!("ML-KEM-768 key pair generated.");
    println!("ML-DSA key pair generated.");
    println!("QuantumVault key generation completed.");
    Ok(true)
}

fn main() {
    match run_cli() {
        Ok(true) => return,
        Ok(false) => {}
        Err(error) => {
            eprintln!("QuantumVault CLI error: {error}");
            std::process::exit(1);
        }
    }

    let mut args = std::env::args_os().skip(1);
    let Some(command) = args.next() else {
        eprintln!("Usage: quantumvault_fs mount <vault-directory> <mountpoint>");
        std::process::exit(1);
    };

    if command != "mount" {
        eprintln!("Usage: quantumvault_fs mount <vault-directory> <mountpoint>");
        std::process::exit(1);
    }

    let Some(directory) = args.next().map(std::path::PathBuf::from) else {
        eprintln!("Missing vault directory");
        eprintln!("Usage: quantumvault_fs mount <vault-directory> <mountpoint>");
        std::process::exit(1);
    };

    let Some(mountpoint) = args.next() else {
        eprintln!("Missing mountpoint");
        eprintln!("Usage: quantumvault_fs mount <vault-directory> <mountpoint>");
        std::process::exit(1);
    };

    if args.next().is_some() {
        eprintln!("Too many arguments");
        std::process::exit(1);
    }

    let password = match prompt_vault_password(false) {
        Ok(password) => password,
        Err(error) => {
            eprintln!("QuantumVault password error: {error}");
            std::process::exit(1);
        }
    };

    let mut config = Config::default();
    config
        .mount_options
        .extend([MountOption::FSName("quantumvault".to_string())]);

    let filesystem = match QuantumVaultFS::new(directory, password) {
        Ok(filesystem) => filesystem,
        Err(error) => {
            eprintln!("Failed to initialize QuantumVault filesystem: {error}");
            std::process::exit(1);
        }
    };

    if let Err(error) = fuser::mount(filesystem, mountpoint, &config) {
        eprintln!("Failed to mount QuantumVault filesystem: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn specific_timestamp_is_preserved() {
        let expected = std::time::UNIX_EPOCH + Duration::from_secs(1234);
        let actual = resolve_timestamp(fuser::TimeOrNow::SpecificTime(expected));
        assert_eq!(actual, expected);
    }

    #[test]
    fn now_timestamp_is_current() {
        let before = std::time::SystemTime::now();
        let actual = resolve_timestamp(fuser::TimeOrNow::Now);
        let after = std::time::SystemTime::now();

        assert!(actual >= before);
        assert!(actual <= after);
    }
}
