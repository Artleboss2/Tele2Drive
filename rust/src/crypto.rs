// Optional file encryption (ported from src/cifra.js):
// - every file is encrypted with AES-256-CTR before it leaves the PC; any slice can be read without
//   downloading the whole file (CTR counter = IV + offset / 16);
// - the random master key is wrapped with the user's password (scrypt + AES-256-GCM) inside the index;
// - on this PC the master key is kept in config.json, encrypted by Windows DPAPI.
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Ctr = ctr::Ctr128BE<Aes256>;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vault {
    pub v: u32,
    pub id: String,
    pub sal: String,
    pub iv: String,
    pub chave: String,
    pub tag: String,
    pub at: i64,
}

fn derivar(senha: &str, sal: &[u8]) -> Result<[u8; 32], String> {
    let params = scrypt::Params::new(15, 8, 1, 32).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    scrypt::scrypt(senha.as_bytes(), sal, &params, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn id_chave(k: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"teledisco-id");
    h.update(k);
    let d = h.finalize();
    d.iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

pub fn embrulhar(chave: &[u8], senha: &str) -> Result<Vault, String> {
    if senha.len() < 6 { return Err("The password must be at least 6 characters.".into()); }
    let sal = crate::util::rand_bytes(16);
    let iv = crate::util::rand_bytes(12);
    let key = derivar(senha, &sal)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut ct = cipher.encrypt(Nonce::from_slice(&iv), chave).map_err(|_| "Could not encrypt the key".to_string())?;
    if ct.len() < 16 { return Err("Could not encrypt the key".into()); }
    let tag = ct.split_off(ct.len() - 16);
    Ok(Vault { v: 1, id: id_chave(chave), sal: B64.encode(&sal), iv: B64.encode(&iv), chave: B64.encode(&ct), tag: B64.encode(&tag), at: crate::util::now_ms() })
}

pub fn abrir_cofre(v: &Vault, senha: &str) -> Result<[u8; 32], String> {
    let falha = || "Wrong encryption password.".to_string();
    let sal = B64.decode(&v.sal).map_err(|_| falha())?;
    let iv = B64.decode(&v.iv).map_err(|_| falha())?;
    let mut ct = B64.decode(&v.chave).map_err(|_| falha())?;
    let tag = B64.decode(&v.tag).map_err(|_| falha())?;
    if iv.len() != 12 || tag.len() != 16 { return Err(falha()); }
    let key = derivar(senha, &sal).map_err(|_| falha())?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| falha())?;
    ct.extend_from_slice(&tag);
    let plain = cipher.decrypt(Nonce::from_slice(&iv), ct.as_ref()).map_err(|_| falha())?;
    if plain.len() != 32 { return Err(falha()); }
    let mut k = [0u8; 32];
    k.copy_from_slice(&plain);
    Ok(k)
}

pub fn criar_cofre(senha: &str) -> Result<([u8; 32], Vault), String> {
    let raw = crate::util::rand_bytes(32);
    let mut chave = [0u8; 32];
    chave.copy_from_slice(&raw);
    let cofre = embrulhar(&chave, senha)?;
    Ok((chave, cofre))
}

fn contador(iv: &[u8], offset: u64) -> [u8; 16] {
    let mut ctr = [0u8; 16];
    if iv.len() >= 16 { ctr.copy_from_slice(&iv[..16]); }
    let add = (offset / 16) as u128;
    let cur = u128::from_be_bytes(ctr);
    let next = cur.wrapping_add(add);
    next.to_be_bytes()
}

/// Encrypts or decrypts (CTR is symmetric) a slice that starts at byte `offset` of the file.
pub fn aplicar_ctr(chave: &[u8], iv_b64: &str, offset: u64, buf: &[u8]) -> Result<Vec<u8>, String> {
    let iv = B64.decode(iv_b64).map_err(|e| e.to_string())?;
    let counter = contador(&iv, offset);
    let mut cipher = Ctr::new_from_slices(chave, &counter).map_err(|_| "Bad encryption key".to_string())?;
    let skip = (offset % 16) as usize;
    if skip > 0 {
        let mut zeros = vec![0u8; skip];
        cipher.apply_keystream(&mut zeros);
    }
    let mut out = buf.to_vec();
    cipher.apply_keystream(&mut out);
    Ok(out)
}

/// Streaming encryptor for a new upload.
pub struct Cifrador {
    pub iv: String,
    cipher: Ctr,
}

impl Cifrador {
    pub fn novo(chave: &[u8]) -> Result<Cifrador, String> {
        let iv = crate::util::rand_bytes(16);
        let cipher = Ctr::new_from_slices(chave, &iv).map_err(|_| "Bad encryption key".to_string())?;
        Ok(Cifrador { iv: B64.encode(&iv), cipher })
    }
    pub fn cifrar(&mut self, buf: &[u8]) -> Vec<u8> {
        let mut out = buf.to_vec();
        self.cipher.apply_keystream(&mut out);
        out
    }
}
