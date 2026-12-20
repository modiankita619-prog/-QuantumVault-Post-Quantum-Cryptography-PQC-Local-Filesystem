//! Safe Rust wrapper around ML-DSA-65 (CRYSTALS-Dilithium) from the C engine.
//! Together with ffi.rs and secure.rs, this file holds all of the project's `unsafe` code.

use crate::secure::SecretBuf;
use std::os::raw::c_int;

extern "C" {
    fn qv_sig_pk_len() -> usize;
    fn qv_sig_sk_len() -> usize;
    fn qv_sig_len() -> usize;
    fn qv_sig_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn qv_sign(sk: *const u8, msg: *const u8, msg_len: usize,
               sig: *mut u8, sig_cap: usize, sig_len: *mut usize) -> c_int;
    fn qv_verify(pk: *const u8, msg: *const u8, msg_len: usize,
                 sig: *const u8, sig_len: usize) -> c_int;
}

pub fn pk_len() -> usize { unsafe { qv_sig_pk_len() } }
pub fn sk_len() -> usize { unsafe { qv_sig_sk_len() } }
pub fn sig_len() -> usize { unsafe { qv_sig_len() } }

/// Returns (verification key, signing key). The signing key lives in locked memory
/// and is wiped with explicit_bzero when dropped.
pub fn keypair() -> Result<(Vec<u8>, SecretBuf), String> {
    let mut pk = vec![0u8; pk_len()];
    let mut sk = SecretBuf::zeroed(sk_len());
    let rc = unsafe { qv_sig_keypair(pk.as_mut_ptr(), sk.as_mut_ptr()) };
    if rc != 0 {
        return Err("signing keypair generation failed".into());
    }
    Ok((pk, sk))
}

/// Sign `msg` with the signing key. The signature has a fixed length.
pub fn sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    if sk.len() != sk_len() {
        return Err("bad signing key length".into());
    }
    let mut sig = vec![0u8; sig_len()];
    let mut n = 0usize;
    let rc = unsafe {
        qv_sign(sk.as_ptr(), msg.as_ptr(), msg.len(),
                sig.as_mut_ptr(), sig.len(), &mut n)
    };
    if rc != 0 {
        return Err("signing failed".into());
    }
    if n != sig.len() {
        return Err("unexpected signature length".into());
    }
    Ok(sig)
}

/// True only if `sig` is a valid signature of `msg` under `pk`.
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != pk_len() || sig.len() != sig_len() {
        return false;
    }
    unsafe { qv_verify(pk.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len()) == 0 }
}

/// The bytes that are signed for a stored file: file name, a zero byte, then the
/// encrypted blob. Binding the name stops an attacker swapping two valid files.
pub fn signed_message(name: &str, blob: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(name.len() + 1 + blob.len());
    m.extend_from_slice(name.as_bytes());
    m.push(0);
    m.extend_from_slice(blob);
    m
}

/// Split a stored file into (encrypted blob, signature). None if it is too short.
pub fn split_sealed(file: &[u8]) -> Option<(&[u8], &[u8])> {
    let sl = sig_len();
    if file.len() < sl {
        return None;
    }
    Some(file.split_at(file.len() - sl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let (pk, sk) = keypair().unwrap();
        let sig = sign(&sk, b"blueprint").unwrap();
        assert_eq!(sig.len(), sig_len());
        assert!(verify(&pk, b"blueprint", &sig));
    }

    #[test]
    fn tampered_message_rejected() {
        let (pk, sk) = keypair().unwrap();
        let sig = sign(&sk, b"blueprint").unwrap();
        assert!(!verify(&pk, b"blueprinT", &sig));
    }

    #[test]
    fn tampered_signature_rejected() {
        let (pk, sk) = keypair().unwrap();
        let mut sig = sign(&sk, b"blueprint").unwrap();
        sig[0] ^= 1;
        assert!(!verify(&pk, b"blueprint", &sig));
    }

    #[test]
    fn wrong_key_rejected() {
        let (_pk1, sk1) = keypair().unwrap();
        let (pk2, _sk2) = keypair().unwrap();
        let sig = sign(&sk1, b"blueprint").unwrap();
        assert!(!verify(&pk2, b"blueprint", &sig));
    }

    #[test]
    fn file_name_is_bound_to_signature() {
        let (pk, sk) = keypair().unwrap();
        let blob = b"encrypted bytes";
        let sig = sign(&sk, &signed_message("a.txt", blob)).unwrap();
        assert!(verify(&pk, &signed_message("a.txt", blob), &sig));
        assert!(!verify(&pk, &signed_message("b.txt", blob), &sig));
    }

    #[test]
    fn split_sealed_rejects_short_files() {
        assert!(split_sealed(&[0u8; 10]).is_none());
        let file = vec![7u8; sig_len() + 5];
        let (blob, sig) = split_sealed(&file).unwrap();
        assert_eq!(blob.len(), 5);
        assert_eq!(sig.len(), sig_len());
    }
}
