// Optional file encryption:
// - new files use versioned authenticated AES-256-GCM chunks. Each file/part has a random 16-byte
//   IV stored as "v2:<base64>"; chunk i uses nonce = iv[..8] || i.to_be_bytes() and AAD binds the
//   format version, chunk index and plaintext length, so bit flips, reordering, truncation and IV
//   swaps fail authentication before any plaintext is returned;
// - legacy files encrypted with AES-256-CTR (IV without the "v2:" prefix) stay readable;
// - the random master key is wrapped with the user's password (scrypt + AES-256-GCM) inside the
//   index; the vault stores its version and KDF parameters and validates them on open;
// - on this PC the master key is kept in config.json, encrypted by Windows DPAPI.
use aes::Aes256;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Ctr = ctr::Ctr128BE<Aes256>;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Plaintext size of one authenticated chunk.
pub const GCM_CHUNK: usize = 1024 * 1024;
/// Authentication tag size added to every chunk.
pub const GCM_TAG: usize = 16;
/// Prefix of the `Part.cx` value for authenticated files.
pub const GCM_PREFIX: &str = "v2:";
/// Minimum password length for a new vault / password change.
pub const SENHA_MIN: usize = 8;

const GCM_AAD_PREFIX: &[u8; 6] = b"t2d-v2";
const VAULT_V1_LOG_N: u8 = 15;
const VAULT_V1_R: u32 = 8;
const VAULT_V1_P: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vault {
    pub v: u32,
    pub id: String,
    pub sal: String,
    pub iv: String,
    pub chave: String,
    pub tag: String,
    pub at: i64,
    /// scrypt parameters (v2+). Older v1 vaults omit them and use the historical defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_n: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p: Option<u32>,
}

/// Checks that stored KDF params are in the supported, bounded whitelist (guards against
/// tampered vault metadata forcing huge CPU/RAM use).
pub fn params_kdf_validos(log_n: u8, r: u32, p: u32) -> bool {
    (14..=17).contains(&log_n) && r == 8 && p == 1
}

fn derivar(senha: &str, sal: &[u8], log_n: u8, r: u32, p: u32) -> Result<[u8; 32], String> {
    if !params_kdf_validos(log_n, r, p) { return Err("Unsupported encryption settings.".into()); }
    let params = scrypt::Params::new(log_n, r, p, 32).map_err(|e| e.to_string())?;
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
    if senha.chars().count() < SENHA_MIN { return Err(format!("The password must be at least {} characters.", SENHA_MIN)); }
    if chave.len() != 32 { return Err("Bad encryption key length.".into()); }
    let sal = crate::util::rand_bytes(16);
    let iv = crate::util::rand_bytes(12);
    let key = derivar(senha, &sal, VAULT_V1_LOG_N, VAULT_V1_R, VAULT_V1_P)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut ct = cipher.encrypt(Nonce::from_slice(&iv), chave).map_err(|_| "Could not encrypt the key".to_string())?;
    if ct.len() < 16 { return Err("Could not encrypt the key".into()); }
    let tag = ct.split_off(ct.len() - 16);
    Ok(Vault {
        v: 2,
        id: id_chave(chave),
        sal: B64.encode(&sal),
        iv: B64.encode(&iv),
        chave: B64.encode(&ct),
        tag: B64.encode(&tag),
        at: crate::util::now_ms(),
        log_n: Some(VAULT_V1_LOG_N),
        r: Some(VAULT_V1_R),
        p: Some(VAULT_V1_P),
    })
}

pub fn abrir_cofre(v: &Vault, senha: &str) -> Result<[u8; 32], String> {
    let falha = || "Wrong encryption password.".to_string();
    let (log_n, r, p) = match v.v {
        1 => (VAULT_V1_LOG_N, VAULT_V1_R, VAULT_V1_P),
        2 => {
            let (Some(log_n), Some(r), Some(p)) = (v.log_n, v.r, v.p) else {
                return Err("Encryption vault metadata is incomplete.".into());
            };
            if !params_kdf_validos(log_n, r, p) {
                return Err("Unsupported encryption settings.".into());
            }
            (log_n, r, p)
        }
        _ => return Err("Unsupported encryption vault version.".into()),
    };
    let sal = B64.decode(&v.sal).map_err(|_| falha())?;
    let iv = B64.decode(&v.iv).map_err(|_| falha())?;
    let mut ct = B64.decode(&v.chave).map_err(|_| falha())?;
    let tag = B64.decode(&v.tag).map_err(|_| falha())?;
    if sal.len() < 16 || iv.len() != 12 || tag.len() != 16 { return Err(falha()); }
    let key = derivar(senha, &sal, log_n, r, p).map_err(|_| falha())?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| falha())?;
    ct.extend_from_slice(&tag);
    let plain = cipher.decrypt(Nonce::from_slice(&iv), ct.as_ref()).map_err(|_| falha())?;
    if plain.len() != 32 { return Err(falha()); }
    let mut k = [0u8; 32];
    k.copy_from_slice(&plain);
    Ok(k)
}

pub fn criar_cofre(senha: &str) -> Result<([u8; 32], Vault), String> {
    if senha.chars().count() < SENHA_MIN { return Err(format!("The password must be at least {} characters.", SENHA_MIN)); }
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

/// Legacy AES-256-CTR: encrypts or decrypts (CTR is symmetric) a slice that starts at byte
/// `offset` of an old file. New uploads never use CTR; see `decifrar_gcm`/`Cifrador`.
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

/// True when `cx` identifies an authenticated v2 file/part rather than legacy CTR.
pub fn e_v2(cx: &str) -> bool {
    cx.starts_with(GCM_PREFIX)
}

fn nonce_v2(iv: &[u8; 16], chunk_index: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&iv[..8]);
    n[8..].copy_from_slice(&chunk_index.to_be_bytes());
    n
}

fn aad_v2(chunk_index: u32, plain_len: u32) -> [u8; 14] {
    let mut aad = [0u8; 14];
    aad[..6].copy_from_slice(GCM_AAD_PREFIX);
    aad[6..10].copy_from_slice(&chunk_index.to_be_bytes());
    aad[10..14].copy_from_slice(&plain_len.to_be_bytes());
    aad
}

fn iv_de_cx(cx: &str) -> Result<[u8; 16], String> {
    let Some(b64) = cx.strip_prefix(GCM_PREFIX) else { return Err("Not an authenticated file IV.".into()); };
    let raw = B64.decode(b64).map_err(|_| "Invalid file IV.".to_string())?;
    if raw.len() != 16 { return Err("Invalid file IV length.".into()); }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&raw);
    Ok(iv)
}

/// Decrypts and authenticates one v2 chunk. `plain_len` is the expected plaintext length of this
/// chunk (the last chunk may be shorter than `GCM_CHUNK`).
pub fn decifrar_gcm(chave: &[u8; 32], cx: &str, chunk_index: u32, plain_len: usize, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if plain_len == 0 || plain_len > GCM_CHUNK { return Err("Invalid encrypted chunk length.".into()); }
    if ciphertext.len() != plain_len + GCM_TAG { return Err("Encrypted chunk has the wrong size.".into()); }
    let iv = iv_de_cx(cx)?;
    let cipher = Aes256Gcm::new_from_slice(chave).map_err(|_| "Bad encryption key".to_string())?;
    let nonce = nonce_v2(&iv, chunk_index);
    let aad = aad_v2(chunk_index, plain_len as u32);
    let plain = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad: &aad })
        .map_err(|_| "File data authentication failed. The file is corrupt or was modified.".to_string())?;
    if plain.len() != plain_len { return Err("File data authentication failed.".into()); }
    Ok(plain)
}

/// Streaming authenticated encryptor for one uploaded file/part.
/// Call `cifrar` with plaintext chunks and `finalizar` once at the end; the concatenated output is
/// the authenticated ciphertext (`plaintext + 16 * chunks` bytes).
pub struct Cifrador {
    iv: [u8; 16],
    cipher: Aes256Gcm,
    buf: Vec<u8>,
    idx: u32,
}

impl Cifrador {
    pub fn novo(chave: &[u8; 32]) -> Result<Cifrador, String> {
        let raw = crate::util::rand_bytes(16);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&raw);
        let cipher = Aes256Gcm::new_from_slice(chave).map_err(|_| "Bad encryption key".to_string())?;
        Ok(Cifrador { iv, cipher, buf: Vec::with_capacity(GCM_CHUNK), idx: 0 })
    }

    /// `v2:<base64(16-byte IV)>`; stored as `Part.cx`.
    pub fn iv(&self) -> String {
        format!("{}{}", GCM_PREFIX, B64.encode(self.iv))
    }

    fn selar(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = nonce_v2(&self.iv, self.idx);
        let aad = aad_v2(self.idx, plain.len() as u32);
        let ct = self.cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &aad })
            .expect("AES-GCM encryption of a 1 MiB chunk cannot fail");
        self.idx = self.idx.checked_add(1).expect("too many encryption chunks");
        ct
    }

    /// Accepts plaintext and returns all newly completed authenticated chunks (1 MiB each, except
    /// the final chunk which is emitted by `finalizar`).
    pub fn cifrar(&mut self, data: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.buf.len() >= GCM_CHUNK {
            let chunk: Vec<u8> = self.buf.drain(..GCM_CHUNK).collect();
            out.extend_from_slice(&self.selar(&chunk));
        }
        out
    }

    /// Emits the final (possibly short) authenticated chunk and resets the buffer.
    pub fn finalizar(&mut self) -> Vec<u8> {
        if self.buf.is_empty() { return Vec::new(); }
        let chunk = std::mem::take(&mut self.buf);
        self.selar(&chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chave_teste() -> [u8; 32] { [7u8; 32] }

    #[test]
    fn gcm_roundtrip_multi_chunk_e_finalizar() {
        let k = chave_teste();
        let mut c = Cifrador::novo(&k).unwrap();
        let cx = c.iv();
        assert!(cx.starts_with("v2:"));
        assert!(e_v2(&cx));
        let dados: Vec<u8> = (0..(GCM_CHUNK * 2 + 123)).map(|i| (i % 251) as u8).collect();
        let mut ct = Vec::new();
        // Feed in odd-sized slices to exercise buffering.
        for pedaco in dados.chunks(300_001) { ct.extend_from_slice(&c.cifrar(pedaco)); }
        ct.extend_from_slice(&c.finalizar());
        assert_eq!(ct.len(), dados.len() + 3 * GCM_TAG);
        assert!(c.finalizar().is_empty());
        // Decrypt the three chunks.
        let mut plain = Vec::new();
        let tam = [GCM_CHUNK, GCM_CHUNK, dados.len() - 2 * GCM_CHUNK];
        let mut off = 0usize;
        for (i, p) in tam.iter().enumerate() {
            let bloco = &ct[off..off + p + GCM_TAG];
            plain.extend_from_slice(&decifrar_gcm(&k, &cx, i as u32, *p, bloco).unwrap());
            off += p + GCM_TAG;
        }
        assert_eq!(plain, dados);
    }

    #[test]
    fn gcm_exact_multiple_of_chunk_and_empty_final() {
        let k = chave_teste();
        let mut c = Cifrador::novo(&k).unwrap();
        let cx = c.iv();
        let dados = vec![0x5Au8; GCM_CHUNK];
        let mut ct = c.cifrar(&dados);
        assert_eq!(ct.len(), GCM_CHUNK + GCM_TAG);
        assert!(c.finalizar().is_empty());
        assert_eq!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK, &ct).unwrap(), dados);
        ct[10] ^= 1;
        assert!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK, &ct).is_err());
    }

    #[test]
    fn gcm_rejeita_tamper_truncamento_troca_de_chunk_iv_chave() {
        let k = chave_teste();
        let mut c = Cifrador::novo(&k).unwrap();
        let cx = c.iv();
        let ca = c.cifrar(&vec![1u8; GCM_CHUNK]);
        assert_eq!(ca.len(), GCM_CHUNK + GCM_TAG);
        let mut cb = c.cifrar(&vec![2u8; 64]);
        cb.extend_from_slice(&c.finalizar());
        assert_eq!(cb.len(), 64 + GCM_TAG);
        assert_eq!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK, &ca).unwrap(), vec![1u8; GCM_CHUNK]);
        assert_eq!(decifrar_gcm(&k, &cx, 1, 64, &cb).unwrap(), vec![2u8; 64]);
        // Flip ciphertext bit.
        let mut ca2 = ca.clone();
        ca2[3] ^= 0x80;
        assert!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK, &ca2).is_err());
        // Flip tag bit.
        let mut cb2 = cb.clone();
        let ultimo = cb2.len() - 1;
        cb2[ultimo] ^= 1;
        assert!(decifrar_gcm(&k, &cx, 1, 64, &cb2).is_err());
        // Truncate.
        assert!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK, &ca[..ca.len() - 1]).is_err());
        // Wrong chunk index / reorder.
        assert!(decifrar_gcm(&k, &cx, 1, GCM_CHUNK, &ca).is_err());
        assert!(decifrar_gcm(&k, &cx, 0, 64, &cb).is_err());
        // Wrong plain_len.
        assert!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK - 1, &ca).is_err());
        // Wrong IV (same key, different random file).
        let c2 = Cifrador::novo(&k).unwrap();
        assert!(decifrar_gcm(&k, &c2.iv(), 0, GCM_CHUNK, &ca).is_err());
        // Modified IV metadata.
        let mut iv_raw = iv_de_cx(&cx).unwrap();
        iv_raw[0] ^= 1;
        let outro_cx = format!("v2:{}", B64.encode(iv_raw));
        assert!(decifrar_gcm(&k, &outro_cx, 0, GCM_CHUNK, &ca).is_err());
        // Wrong key.
        let mut k2 = k;
        k2[0] ^= 1;
        assert!(decifrar_gcm(&k2, &cx, 0, GCM_CHUNK, &ca).is_err());
        // Missing prefix / short IV / bad base64.
        assert!(decifrar_gcm(&k, &cx[3..], 0, GCM_CHUNK, &ca).is_err());
        assert!(decifrar_gcm(&k, &format!("v2:{}", B64.encode([0u8; 8])), 0, GCM_CHUNK, &ca).is_err());
        assert!(decifrar_gcm(&k, "v2:***", 0, GCM_CHUNK, &ca).is_err());
        // Empty/oversized chunk length limits.
        assert!(decifrar_gcm(&k, &cx, 0, 0, &[]).is_err());
        assert!(decifrar_gcm(&k, &cx, 0, GCM_CHUNK + 1, &vec![0u8; GCM_CHUNK + 1 + GCM_TAG]).is_err());
    }

    #[test]
    fn ctr_legado_continua_legivel() {
        let k = chave_teste();
        let iv = crate::util::rand_bytes(16);
        let iv_b64 = B64.encode(&iv);
        let plain = b"legacy file contents";
        let mut cipher = Ctr::new_from_slices(&k, &iv).unwrap();
        let mut ct = plain.to_vec();
        cipher.apply_keystream(&mut ct);
        assert!(!e_v2(&iv_b64));
        assert_eq!(aplicar_ctr(&k, &iv_b64, 0, &ct).unwrap(), plain);
    }

    #[test]
    fn cofre_v2_guarda_params_e_rejeita_senha_curta() {
        assert!(embrulhar(b"12345678901234567890123456789012", "1234567").is_err());
        assert!(criar_cofre("123456").is_err());
        let (k, v) = criar_cofre("correct horse battery").unwrap();
        assert_eq!(v.v, 2);
        assert_eq!(v.log_n, Some(VAULT_V1_LOG_N));
        assert_eq!(v.r, Some(VAULT_V1_R));
        assert_eq!(v.p, Some(VAULT_V1_P));
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["log_n"], 15);
        assert_eq!(json["r"], 8);
        assert_eq!(json["p"], 1);
        let v2: Vault = serde_json::from_value(json).unwrap();
        assert_eq!(abrir_cofre(&v2, "correct horse battery").unwrap(), k);
        assert!(abrir_cofre(&v2, "wrong password").is_err());
    }

    #[test]
    fn cofre_v1_compativel_sem_params() {
        // Build a legacy v1 vault (no log_n/r/p fields) using the old format.
        let chave = [9u8; 32];
        let sal = crate::util::rand_bytes(16);
        let iv = crate::util::rand_bytes(12);
        let key = derivar("oldpassword", &sal, VAULT_V1_LOG_N, VAULT_V1_R, VAULT_V1_P).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut ct = cipher.encrypt(Nonce::from_slice(&iv), chave.as_ref()).unwrap();
        let tag = ct.split_off(ct.len() - 16);
        let mut json = serde_json::json!({
            "v": 1, "id": id_chave(&chave), "sal": B64.encode(&sal), "iv": B64.encode(&iv),
            "chave": B64.encode(&ct), "tag": B64.encode(&tag), "at": 1
        });
        let v: Vault = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(abrir_cofre(&v, "oldpassword").unwrap(), chave);
        // Unknown version rejected (fails before any KDF work).
        json["v"] = serde_json::json!(3);
        let v3: Vault = serde_json::from_value(json).unwrap();
        assert!(abrir_cofre(&v3, "oldpassword").is_err());
    }

    #[test]
    fn cofre_v2_rejeita_params_tamperados_e_incompletos() {
        let (_k, v) = criar_cofre("correct horse battery").unwrap();
        for (campo, valor) in [("log_n", serde_json::json!(40u8)), ("log_n", serde_json::json!(13u8)), ("r", serde_json::json!(999u32)), ("p", serde_json::json!(9u32))] {
            let mut j = serde_json::to_value(&v).unwrap();
            j[campo] = valor;
            let bad: Vault = serde_json::from_value(j).unwrap();
            assert!(abrir_cofre(&bad, "correct horse battery").is_err(), "tampered {}", campo);
        }
        let mut j = serde_json::to_value(&v).unwrap();
        j.as_object_mut().unwrap().remove("log_n");
        let bad: Vault = serde_json::from_value(j).unwrap();
        assert!(bad.log_n.is_none());
        assert!(abrir_cofre(&bad, "correct horse battery").is_err());
        assert!(!params_kdf_validos(15, 8, 2));
        assert!(!params_kdf_validos(15, 9, 1));
        assert!(params_kdf_validos(15, 8, 1));
    }
}
