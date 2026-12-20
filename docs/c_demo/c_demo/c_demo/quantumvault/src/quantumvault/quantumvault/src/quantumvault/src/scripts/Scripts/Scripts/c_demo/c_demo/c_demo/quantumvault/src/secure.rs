//! Memory protection and master-password key wrapping (Week 4).
//! Together with ffi.rs and sign.rs, this file holds all of the project's `unsafe` code.

use std::ffi::CString;
use std::ops::{Deref, DerefMut};
use std::os::raw::{c_char, c_int, c_void};

extern "C" {
    fn qv_lock_memory(p: *mut c_void, len: usize) -> c_int;
    fn qv_unlock_memory(p: *mut c_void, len: usize);
    fn qv_wipe(p: *mut c_void, len: usize);
    fn qv_disable_core_dumps() -> c_int;
    fn qv_read_password(prompt: *const c_char, buf: *mut u8, cap: usize) -> c_int;
    fn qv_wrap_overhead() -> usize;
    fn qv_key_wrap(secret: *const u8, len: usize, pw: *const u8, pw_len: usize,
                   out: *mut u8, out_cap: usize, out_len: *mut usize) -> c_int;
    fn qv_key_unwrap(blob: *const u8, blob_len: usize, pw: *const u8, pw_len: usize,
                     out: *mut u8, out_cap: usize, out_len: *mut usize) -> c_int;
}

/// A fixed-size secret (key or password) that is locked into RAM with mlock, so it
/// can never be swapped to disk, and is wiped with explicit_bzero when dropped.
pub struct SecretBuf {
    v: Vec<u8>,
    locked: bool,
}

impl SecretBuf {
    /// A zero-filled secret buffer of `len` bytes.
    pub fn zeroed(len: usize) -> Self {
        Self::from_vec(vec![0u8; len])
    }

    /// Take ownership of `v` (it must never be resized afterwards) and lock it in RAM.
    pub fn from_vec(v: Vec<u8>) -> Self {
        let locked = v.is_empty()
            || unsafe { qv_lock_memory(v.as_ptr() as *mut c_void, v.len()) } == 0;
        SecretBuf { v, locked }
    }

    /// True if the buffer is locked in RAM (mlock succeeded).
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Deref for SecretBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.v
    }
}

impl DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.v
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        if !self.v.is_empty() {
            unsafe {
                qv_wipe(self.v.as_mut_ptr() as *mut c_void, self.v.len());
                if self.locked {
                    qv_unlock_memory(self.v.as_mut_ptr() as *mut c_void, self.v.len());
                }
            }
        }
    }
}

/// Turn off core dumps so a crash can never write keys to disk.
pub fn harden_process() -> bool {
    unsafe { qv_disable_core_dumps() == 0 }
}

/// Read a password without echo. If the environment variable `var` is set it is
/// used instead (meant for automated tests only: environment variables are visible
/// to the same user in /proc, so do not use it for real vaults).
pub fn read_password_from(var: &str, prompt: &str) -> Result<SecretBuf, String> {
    if let Ok(p) = std::env::var(var) {
        if !p.is_empty() {
            return Ok(SecretBuf::from_vec(p.into_bytes()));
        }
    }
    let cprompt = CString::new(prompt).map_err(|_| "invalid prompt".to_string())?;
    let mut buf = SecretBuf::zeroed(256);
    let cap = buf.len();
    let n = unsafe { qv_read_password(cprompt.as_ptr(), buf.as_mut_ptr(), cap) };
    if n <= 0 {
        return Err("no password entered (or it was longer than 255 bytes)".into());
    }
    Ok(SecretBuf::from_vec(buf[..n as usize].to_vec()))
}

pub fn read_password(prompt: &str) -> Result<SecretBuf, String> {
    read_password_from("QV_PASSWORD", prompt)
}

pub fn wrap_overhead() -> usize {
    unsafe { qv_wrap_overhead() }
}

/// Protect `secret` with `password` (scrypt + AES-256-GCM). The result is safe to store on disk.
pub fn wrap_key(secret: &[u8], password: &[u8]) -> Result<Vec<u8>, String> {
    if password.is_empty() {
        return Err("empty password".into());
    }
    let mut out = vec![0u8; secret.len() + wrap_overhead()];
    let mut n = 0usize;
    let rc = unsafe {
        qv_key_wrap(secret.as_ptr(), secret.len(), password.as_ptr(), password.len(),
                    out.as_mut_ptr(), out.len(), &mut n)
    };
    if rc != 0 || n != out.len() {
        return Err("could not protect the key with the password".into());
    }
    Ok(out)
}

/// Recover a secret from a protected key file. The result is locked in RAM.
pub fn unwrap_key(blob: &[u8], password: &[u8]) -> Result<SecretBuf, String> {
    if blob.len() < wrap_overhead() {
        return Err("protected key file is too short".into());
    }
    let mut out = SecretBuf::zeroed(blob.len() - wrap_overhead());
    let mut n = 0usize;
    let cap = out.len();
    let rc = unsafe {
        qv_key_unwrap(blob.as_ptr(), blob.len(), password.as_ptr(), password.len(),
                      out.as_mut_ptr(), cap, &mut n)
    };
    if rc != 0 || n != cap {
        return Err("wrong password or damaged key file".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_unwrap() {
        let secret = b"secret key bytes";
        let blob = wrap_key(secret, b"password1").unwrap();
        assert_eq!(blob.len(), secret.len() + wrap_overhead());
        let key = unwrap_key(&blob, b"password1").unwrap();
        assert_eq!(&*key, &secret[..]);
    }

    #[test]
    fn wrong_password_rejected() {
        let blob = wrap_key(b"secret key bytes", b"password1").unwrap();
        assert!(unwrap_key(&blob, b"password2").is_err());
    }

    #[test]
    fn tampered_blob_rejected() {
        let mut blob = wrap_key(b"secret key bytes", b"password1").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(unwrap_key(&blob, b"password1").is_err());
    }

    #[test]
    fn tampered_header_rejected() {
        let mut blob = wrap_key(b"secret key bytes", b"password1").unwrap();
        blob[5] ^= 1; // inside the salt
        assert!(unwrap_key(&blob, b"password1").is_err());
    }

    #[test]
    fn empty_password_rejected() {
        assert!(wrap_key(b"x", b"").is_err());
    }

    #[test]
    fn secret_buf_is_zeroed_and_sized() {
        let b = SecretBuf::zeroed(64);
        assert_eq!(b.len(), 64);
        assert!(b.iter().all(|&x| x == 0));
    }
}
