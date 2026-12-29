// GitHub release check and automatic in-place update for Tele2Drive.
//
// The update source is a configurable GitHub repository (`owner/repo`). Only release pages and
// asset URLs on github.com for that exact repository are accepted, and an update is installed
// only after its SHA-256 digest from the GitHub API matches the downloaded bytes.

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const REPO_PADRAO: &str = "Artleboss2/Tele2Drive";
pub const ASSET_ATUALIZACAO: &str = "Tele2Drive-Public-Portable.exe";
pub const MAX_DOWNLOAD_BYTES: u64 = 200 * 1024 * 1024;

/// Parse a GitHub repository link or `owner/repo` into a strict `owner/repo` string.
pub fn normalizar_repo(input: &str) -> Result<String, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty repository".into());
    }
    if s.len() > 300 {
        return Err("repository link is too long".into());
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '\\' | '%' | '?' | '#' | '@')) {
        return Err("repository link contains invalid characters".into());
    }
    let path = if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        let Some((host, rest)) = rest.split_once('/') else {
            return Err("repository link has no repository".into());
        };
        let host = host.to_ascii_lowercase();
        if host != "github.com" && host != "www.github.com" {
            return Err("only github.com repository links are accepted".into());
        }
        rest
    } else if let Some(rest) = s.strip_prefix("github.com/").or_else(|| s.strip_prefix("www.github.com/")) {
        rest
    } else {
        if s.contains("://") || s.contains(':') {
            return Err("only github.com repository links are accepted".into());
        }
        s
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    let Some((owner, repo)) = path.split_once('/') else {
        return Err("repository must be owner/repo".into());
    };
    if repo.contains('/') {
        return Err("repository link has extra path components".into());
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !parte_repo_valida(owner) || !parte_repo_valida(repo) {
        return Err("invalid GitHub owner or repository name".into());
    }
    Ok(format!("{}/{}", owner, repo))
}

fn parte_repo_valida(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 100
        && p != "."
        && p != ".."
        && !p.contains("..")
        && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Resolve the configured update repository. An empty value means the default project repository.
pub fn repo_de_config(val: Option<&str>) -> Result<String, String> {
    match val.map(str::trim) {
        None | Some("") => Ok(REPO_PADRAO.to_string()),
        Some(s) => normalizar_repo(s),
    }
}

fn tag_seguro(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && !tag.contains("..")
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Strict `x.y.z` (optionally prefixed with `v`): no suffixes, spaces or extra parts.
pub fn versao_estrita(v: &str) -> Option<[u64; 3]> {
    let s = v.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let partes: Vec<&str> = s.split('.').collect();
    if partes.len() != 3 { return None; }
    let mut out = [0u64; 3];
    for (i, p) in partes.iter().enumerate() {
        if p.is_empty() || p.len() > 9 || !p.chars().all(|c| c.is_ascii_digit()) { return None; }
        out[i] = p.parse().ok()?;
    }
    Some(out)
}

fn tag_release_valido(tag: &str) -> bool {
    tag_seguro(tag) && versao_estrita(tag).is_some()
}

fn asset_seguro(nome: &str) -> bool {
    !nome.is_empty()
        && nome.len() <= 200
        && nome != "."
        && nome != ".."
        && !nome.contains("..")
        && nome.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

pub fn api_url(repo: &str) -> Result<String, String> {
    let repo = normalizar_repo(repo)?;
    Ok(format!("https://api.github.com/repos/{}/releases/latest", repo))
}

pub fn tag_url(repo: &str, tag: &str) -> Result<String, String> {
    let repo = normalizar_repo(repo)?;
    if !tag_seguro(tag) {
        return Err("unexpected tag".into());
    }
    Ok(format!("https://github.com/{}/releases/tag/{}", repo, tag))
}

pub fn download_url(repo: &str, tag: &str, asset: &str) -> Result<String, String> {
    let repo = normalizar_repo(repo)?;
    if !tag_seguro(tag) || !asset_seguro(asset) {
        return Err("unexpected release asset".into());
    }
    Ok(format!("https://github.com/{}/releases/download/{}/{}", repo, tag, asset))
}

/// Split a strict `https://github.com/{owner}/{repo}/releases/tag/{tag}` URL.
fn partes_tag(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let (repo, tail) = rest.split_once("/releases/tag/")?;
    let repo = normalizar_repo(repo).ok()?;
    Some((repo, tail.to_string()))
}

/// Split a strict `https://github.com/{owner}/{repo}/releases/download/{tag}/{asset}` URL.
fn partes_download(url: &str) -> Option<(String, String, String)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let (repo, tail) = rest.split_once("/releases/download/")?;
    let repo = normalizar_repo(repo).ok()?;
    let mut it = tail.split('/');
    let tag = it.next()?;
    let asset = it.next()?;
    if it.next().is_some() || !tag_seguro(tag) || !asset_seguro(asset) {
        return None;
    }
    Some((repo, tag.to_string(), asset.to_string()))
}

/// Any repository's own GitHub release tag URL with a simple safe tag.
pub fn url_release_valida(url: &str) -> bool {
    match partes_tag(url) {
        Some((_, tag)) => tag_seguro(&tag),
        None => false,
    }
}

/// A release tag URL that belongs to the given repository (case-insensitive owner/repo match).
pub fn url_release_valida_para(repo: &str, url: &str) -> bool {
    let Ok(repo) = normalizar_repo(repo) else { return false };
    match partes_tag(url) {
        Some((url_repo, tag)) => url_repo.eq_ignore_ascii_case(&repo) && tag_seguro(&tag),
        None => false,
    }
}

/// A release asset download URL that belongs to the given repository.
pub fn url_download_valida_para(repo: &str, url: &str) -> bool {
    let Ok(repo) = normalizar_repo(repo) else { return false };
    match partes_download(url) {
        Some((url_repo, _, _)) => url_repo.eq_ignore_ascii_case(&repo),
        None => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub page_url: String,
    pub asset_name: String,
    pub asset_url: String,
    pub digest: String,
    pub size: Option<u64>,
}

fn digest_sha256_valido(digest: &str) -> Option<String> {
    let lower = digest.trim().to_ascii_lowercase();
    let hex = lower.strip_prefix("sha256:")?;
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("sha256:{}", hex))
    } else {
        None
    }
}

fn hex_digest_valido(hex: &str) -> Option<String> {
    let lower = hex.trim().to_ascii_lowercase();
    let lower = lower.strip_prefix("sha256:").unwrap_or(&lower).to_string();
    if lower.len() == 64 && lower.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(lower)
    } else {
        None
    }
}

/// Parse and validate a GitHub "latest release" JSON payload for the given repository.
pub fn parse_release_json(v: &Value, repo: &str) -> Result<ReleaseInfo, String> {
    let repo = normalizar_repo(repo)?;
    if v.get("draft").and_then(|d| d.as_bool()).unwrap_or(false)
        || v.get("prerelease").and_then(|p| p.as_bool()).unwrap_or(false)
    {
        return Err("latest release is a draft or prerelease".into());
    }
    let tag = v.get("tag_name").and_then(|t| t.as_str()).unwrap_or("");
    if !tag_seguro(tag) || !tag_release_valido(tag) {
        return Err("unexpected tag".into());
    }
    let page_url = v.get("html_url").and_then(|u| u.as_str()).unwrap_or("");
    if !url_release_valida_para(&repo, page_url) {
        return Err("release page URL is not a valid release link for this repository".into());
    }
    // The page must be the tag URL for this exact tag (the API can return another tag's URL).
    let partes = partes_tag(page_url).ok_or("invalid release page URL")?;
    if !partes.1.eq_ignore_ascii_case(tag) {
        return Err("release page URL does not match the release tag".into());
    }
    // Rebuild the URL with the validated repository, tag and canonical GitHub form.
    let page_url = tag_url(&repo, tag)?;
    let assets = v
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or("release has no assets")?;
    let asset = assets
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(ASSET_ATUALIZACAO))
        .ok_or_else(|| format!("release asset {} not found", ASSET_ATUALIZACAO))?;
    let asset_url = asset
        .get("browser_download_url")
        .and_then(|u| u.as_str())
        .unwrap_or("");
    if !url_download_valida_para(&repo, asset_url) {
        return Err("release asset URL is not a valid download link for this repository".into());
    }
    let partes_dl = partes_download(asset_url).ok_or("invalid release asset URL")?;
    if !partes_dl.1.eq_ignore_ascii_case(tag) || partes_dl.2 != ASSET_ATUALIZACAO {
        return Err("release asset URL does not match this release".into());
    }
    // Keep the canonical configured repo casing in the asset URL.
    let asset_url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        repo, tag, ASSET_ATUALIZACAO
    );
    let digest = asset
        .get("digest")
        .and_then(|d| d.as_str())
        .and_then(digest_sha256_valido)
        .ok_or("release asset has no valid sha256 digest")?;
    let size = match asset.get("size") {
        None | Some(Value::Null) => None,
        Some(s) => {
            let n = s.as_u64().ok_or("invalid release asset size")?;
            if n == 0 || n > MAX_DOWNLOAD_BYTES {
                return Err("release asset size is invalid or too large".into());
            }
            Some(n)
        }
    };
    Ok(ReleaseInfo {
        tag: tag.to_string(),
        page_url,
        asset_name: ASSET_ATUALIZACAO.to_string(),
        asset_url,
        digest,
        size,
    })
}

pub fn buscar_release(repo: &str) -> Result<ReleaseInfo, String> {
    let repo = normalizar_repo(repo)?;
    let url = api_url(&repo)?;
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(20))
        .timeout_write(Duration::from_secs(20))
        .build();
    let resp = agent
        .get(&url)
        .set("User-Agent", "Tele2Drive-update-check")
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {}", code),
            ureq::Error::Transport(t) => format!("network error: {}", t),
        })?;
    let txt = resp.into_string().map_err(|_| "invalid JSON".to_string())?;
    let v: Value = serde_json::from_str(&txt).map_err(|_| "invalid JSON".to_string())?;
    parse_release_json(&v, &repo)
}

fn sha256_hex_leitor<R: Read>(mut r: R) -> Result<String, String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(|e| format!("read failed: {}", e))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

fn sha256_hex_arquivo(arquivo: &Path) -> Result<String, String> {
    let f = File::open(arquivo).map_err(|e| format!("cannot open file: {}", e))?;
    sha256_hex_leitor(f)
}

/// Check a file's SHA-256 against a 64-hex digest (optionally prefixed with `sha256:`).
pub fn verificar_sha256(arquivo: &Path, digest_hex: &str) -> Result<(), String> {
    let esperado = hex_digest_valido(digest_hex).ok_or("invalid sha256 digest")?;
    let atual = sha256_hex_arquivo(arquivo)?;
    if atual != esperado {
        return Err("downloaded file checksum does not match the release digest".into());
    }
    Ok(())
}

fn sufixo_unico() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{:x}", std::process::id(), nanos)
}

fn nome_arquivo(p: &Path) -> Result<String, String> {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "invalid file path".to_string())
}

/// Download a validated release asset to `destino`, verify size and SHA-256, then publish it.
pub fn baixar_atualizacao(release: &ReleaseInfo, destino: &Path) -> Result<(), String> {
    if release.asset_name != ASSET_ATUALIZACAO {
        return Err("unexpected update asset name".into());
    }
    let Some((_, _, asset)) = partes_download(&release.asset_url) else {
        return Err("invalid release download URL".into());
    };
    if asset != ASSET_ATUALIZACAO {
        return Err("release download URL does not match the update asset".into());
    }
    let digest = digest_sha256_valido(&release.digest).ok_or("invalid release digest")?;
    if let Some(sz) = release.size {
        if sz == 0 || sz > MAX_DOWNLOAD_BYTES {
            return Err("release asset size is invalid or too large".into());
        }
    }
    let limite = release.size.unwrap_or(MAX_DOWNLOAD_BYTES).min(MAX_DOWNLOAD_BYTES);
    if let Some(parent) = destino.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("cannot create update folder: {}", e))?;
        }
    }
    let nome_dest = nome_arquivo(destino)?;
    let tmp = destino.with_file_name(format!(".{}.part-{}", nome_dest, sufixo_unico()));
    let resultado = (|| -> Result<(), String> {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(20))
            .timeout_read(Duration::from_secs(120))
            .timeout_write(Duration::from_secs(30))
            .build();
        let resp = agent
            .get(&release.asset_url)
            .set("User-Agent", "Tele2Drive-updater")
            .set("Accept", "application/octet-stream")
            .call()
            .map_err(|e| match e {
                ureq::Error::Status(code, _) => format!("download failed: HTTP {}", code),
                ureq::Error::Transport(t) => format!("download failed: network error: {}", t),
            })?;
        if resp.status() != 200 {
            return Err(format!("download failed: HTTP {}", resp.status()));
        }
        let declarado = resp
            .header("Content-Length")
            .and_then(|s| s.trim().parse::<u64>().ok());
        if let Some(cl) = declarado {
            if cl > limite {
                return Err("update download is larger than expected".into());
            }
            if let Some(sz) = release.size {
                if cl != sz {
                    return Err("update download size does not match the release".into());
                }
            }
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create update file: {}", e))?;
        let mut leitor = resp.into_reader();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let n = leitor.read(&mut buf).map_err(|e| format!("download read failed: {}", e))?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or("update download is too large")?;
            if total > limite {
                return Err("update download is larger than expected".into());
            }
            f.write_all(&buf[..n]).map_err(|e| format!("cannot write update file: {}", e))?;
        }
        f.flush().map_err(|e| format!("cannot flush update file: {}", e))?;
        f.sync_all().map_err(|e| format!("cannot sync update file: {}", e))?;
        drop(f);
        if let Some(sz) = release.size {
            if total != sz {
                return Err("update download size does not match the release".into());
            }
        }
        verificar_sha256(&tmp, &digest)?;
        if destino.exists() {
            fs::remove_file(destino).map_err(|e| format!("cannot replace update file: {}", e))?;
        }
        fs::rename(&tmp, destino).map_err(|e| format!("cannot store update file: {}", e))?;
        Ok(())
    })();
    if resultado.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    resultado
}

fn copiar_sincronizado(origem: &Path, destino: &Path) -> Result<(), String> {
    fs::copy(origem, destino).map_err(|e| format!("cannot stage update file: {}", e))?;
    let f = OpenOptions::new()
        .write(true)
        .open(destino)
        .map_err(|e| format!("cannot open staged update file: {}", e))?;
    f.sync_all().map_err(|e| format!("cannot sync staged update file: {}", e))?;
    Ok(())
}

fn trocar_exe_com(staged: &Path, current: &Path, falhar_publicacao: bool) -> Result<PathBuf, String> {
    if !staged.is_file() {
        return Err("staged update file is missing".into());
    }
    if !current.is_file() {
        return Err("current executable is missing".into());
    }
    if staged == current {
        return Err("staged update file is the current executable".into());
    }
    let dir = current.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let nome = nome_arquivo(current)?;
    let chave = sufixo_unico();
    let tmp = dir.join(format!("{}.update.tmp-{}", nome, chave));
    let old = dir.join(format!("{}.old-{}", nome, chave));
    copiar_sincronizado(staged, &tmp)?;
    if let Err(e) = fs::rename(current, &old) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot move current executable: {}", e));
    }
    let publicar = if falhar_publicacao {
        Err("simulated publish failure".to_string())
    } else {
        fs::rename(&tmp, current).map_err(|e| format!("cannot install new executable: {}", e))
    };
    match publicar {
        Ok(()) => Ok(old),
        Err(e) => {
            let restaurado = fs::rename(&old, current);
            let _ = fs::remove_file(&tmp);
            if let Err(re) = restaurado {
                return Err(format!("{}; rollback failed: {}", e, re));
            }
            Err(e)
        }
    }
}

/// Replace the running executable with the staged file, keeping the old one as `<name>.old-*`.
pub fn trocar_exe(staged: &Path, current: &Path) -> Result<PathBuf, String> {
    trocar_exe_com(staged, current, false)
}

/// Replace the executable and start the new version with `--updated`.
pub fn aplicar_atualizacao(staged: &Path, current: &Path) -> Result<PathBuf, String> {
    let old = trocar_exe(staged, current)?;
    let dir = current
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut cmd = std::process::Command::new(current);
    cmd.arg("--updated")
        .current_dir(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    if let Err(e) = cmd.spawn() {
        // Put the old executable back if the new one could not start.
        let _ = fs::remove_file(current);
        let _ = fs::rename(&old, current);
        return Err(format!("cannot start the updated app: {}", e));
    }
    spawn_cleanup_old_versions(dir);
    Ok(old)
}

fn bases_de_limpeza(exe_atual: Option<&str>) -> Vec<String> {
    let mut bases = vec!["Tele2Drive-Public-Portable.exe".to_string()];
    if let Some(n) = exe_atual {
        if !n.is_empty() && !bases.iter().any(|b| b == n) {
            bases.push(n.to_string());
        }
    }
    bases
}

fn eh_sobra_nossa(nome: &str, bases: &[String]) -> bool {
    for base in bases {
        if nome == base {
            continue;
        }
        let old_prefix = format!("{}.old-", base);
        let tmp_prefix = format!("{}.update.tmp", base);
        if nome == format!("{}.old", base) || nome.starts_with(&old_prefix) || nome.starts_with(&tmp_prefix) {
            return true;
        }
    }
    false
}

fn sobras_na_pasta(exe_dir: &Path) -> bool {
    let atual = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()));
    let bases = bases_de_limpeza(atual.as_deref());
    let Ok(rd) = fs::read_dir(exe_dir) else { return false };
    rd.filter_map(|e| e.ok())
        .any(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false) && eh_sobra_nossa(&e.file_name().to_string_lossy(), &bases))
}

/// Remove old executable backups and staged update leftovers from the executable folder.
pub fn cleanup_old_versions(exe_dir: &Path) -> usize {
    let atual_path = std::env::current_exe().ok();
    let atual_nome = atual_path
        .as_ref()
        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()));
    let bases = bases_de_limpeza(atual_nome.as_deref());
    let Ok(rd) = fs::read_dir(exe_dir) else { return 0 };
    let mut removidos = 0usize;
    for entry in rd.filter_map(|e| e.ok()) {
        let nome = entry.file_name().to_string_lossy().to_string();
        if !eh_sobra_nossa(&nome, &bases) {
            continue;
        }
        let caminho = entry.path();
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        if atual_path.as_ref().map(|p| p == &caminho).unwrap_or(false) {
            continue;
        }
        if fs::remove_file(&caminho).is_ok() {
            removidos += 1;
        }
    }
    removidos
}

/// Retry cleanup in the background, because Windows keeps the old executable locked briefly.
pub fn spawn_cleanup_old_versions(exe_dir: PathBuf) {
    std::thread::spawn(move || {
        for tentativa in 0..12 {
            cleanup_old_versions(&exe_dir);
            if !sobras_na_pasta(&exe_dir) {
                break;
            }
            let espera = if tentativa < 4 { 250 } else { 1000 };
            std::thread::sleep(Duration::from_millis(espera));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(nome: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("t2d-updater-{}-{}-{}", nome, std::process::id(), sufixo_unico()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn release_json(repo: &str) -> Value {
        json!({
            "draft": false,
            "prerelease": false,
            "tag_name": "v0.16.0",
            "html_url": format!("https://github.com/{}/releases/tag/v0.16.0", repo),
            "assets": [
                {"name": "other.zip", "browser_download_url": format!("https://github.com/{}/releases/download/v0.16.0/other.zip", repo), "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                {"name": ASSET_ATUALIZACAO, "size": 1234, "browser_download_url": format!("https://github.com/{}/releases/download/v0.16.0/{}", repo, ASSET_ATUALIZACAO), "digest": "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
            ]
        })
    }

    #[test]
    fn normaliza_links_de_repositorio() {
        assert_eq!(normalizar_repo("Artleboss2/Tele2Drive").unwrap(), "Artleboss2/Tele2Drive");
        assert_eq!(normalizar_repo("  https://github.com/SomeOne/MyRepo/  ").unwrap(), "SomeOne/MyRepo");
        assert_eq!(normalizar_repo("http://www.github.com/SomeOne/MyRepo.git").unwrap(), "SomeOne/MyRepo");
        assert_eq!(normalizar_repo("github.com/a/b").unwrap(), "a/b");
        for bad in [
            "",
            "https://gitlab.com/a/b",
            "https://evil.test/a/b",
            "https://github.com@evil.test/a/b",
            "https://user:pass@github.com/a/b",
            "https://github.com/a/b/extra",
            "https://github.com/a",
            "a/b/c",
            "a/b?x=1",
            "a/b#frag",
            "a/b%2e%2e",
            "a/..",
            "../b",
            "a/b c",
            "a//b",
            "ftp://github.com/a/b",
        ] {
            assert!(normalizar_repo(bad).is_err(), "should reject {:?}", bad);
        }
        assert_eq!(repo_de_config(None).unwrap(), REPO_PADRAO);
        assert_eq!(repo_de_config(Some("  ")).unwrap(), REPO_PADRAO);
        assert!(repo_de_config(Some("not a repo")).is_err());
    }

    #[test]
    fn constroi_e_valida_urls_por_repositorio() {
        let repo = "OutroDono/OutroProjeto";
        assert_eq!(api_url(repo).unwrap(), "https://api.github.com/repos/OutroDono/OutroProjeto/releases/latest");
        assert_eq!(tag_url(repo, "v0.16.0").unwrap(), "https://github.com/OutroDono/OutroProjeto/releases/tag/v0.16.0");
        assert_eq!(
            download_url(repo, "v0.16.0", ASSET_ATUALIZACAO).unwrap(),
            format!("https://github.com/OutroDono/OutroProjeto/releases/download/v0.16.0/{}", ASSET_ATUALIZACAO)
        );
        let url = tag_url(repo, "v0.16.0").unwrap();
        assert!(url_release_valida(&url));
        assert!(url_release_valida_para(repo, &url));
        assert!(url_release_valida_para("outrodono/outroprojeto", &url));
        assert!(!url_release_valida_para("Artleboss2/Tele2Drive", &url));
        assert!(!url_release_valida_para(repo, "https://github.com/OutroDono/OutroProjeto/releases/tag/v0.16.0?x=1"));
        assert!(!url_release_valida_para(repo, "http://github.com/OutroDono/OutroProjeto/releases/tag/v0.16.0"));
        assert!(!url_release_valida_para(repo, "https://github.com/OutroDono/OutroProjeto/releases/tag/v0.16.0/x"));
        assert!(!url_release_valida_para(repo, "https://github.com/OutroDono/OutroProjeto/releases/tag/"));
        let dl = download_url(repo, "v0.16.0", ASSET_ATUALIZACAO).unwrap();
        assert!(url_download_valida_para(repo, &dl));
        assert!(!url_download_valida_para(repo, &url));
        assert!(!url_download_valida_para(repo, &dl.replace("/releases/download/", "/releases/tag/")));
        assert!(!url_download_valida_para("Artleboss2/Tele2Drive", &dl));
        assert!(!url_download_valida_para(repo, "https://github.com/OutroDono/OutroProjeto/releases/download/v0.16.0/../x"));
        assert!(!url_download_valida_para(repo, &format!("{}/extra", dl)));
        assert!(!url_download_valida_para(repo, &dl.replace("v0.16.0", "v0.16.0&x")));
    }

    #[test]
    fn urls_de_release_continuam_estritas() {
        assert!(url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0"));
        assert!(url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/v1.2.3-rc1"));
        assert!(!url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0&calc"));
        assert!(!url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0?x=1"));
        assert!(!url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0/../../x"));
        assert!(!url_release_valida("https://github.com/Artleboss2/Tele2Drive/releases/tag/"));
        assert!(!url_release_valida("https://evil.test/Artleboss2/Tele2Drive/releases/tag/v0.16.0"));
        assert!(!url_release_valida("http://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0"));
        assert!(!url_release_valida("https://github.com@evil.test/Artleboss2/Tele2Drive/releases/tag/v0.16.0"));
    }

    #[test]
    fn parse_release_valida_repositorio_asset_e_digest() {
        let repo = "Dono/Repo";
        let r = parse_release_json(&release_json(repo), repo).unwrap();
        assert_eq!(r.tag, "v0.16.0");
        assert_eq!(r.page_url, format!("https://github.com/{}/releases/tag/v0.16.0", repo));
        assert_eq!(r.asset_url, download_url(repo, "v0.16.0", ASSET_ATUALIZACAO).unwrap());
        assert_eq!(r.digest, "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(r.size, Some(1234));

        let mut v = release_json(repo);
        v["draft"] = json!(true);
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["prerelease"] = json!(true);
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["html_url"] = json!("https://evil.test/Dono/Repo/releases/tag/v0.16.0");
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["html_url"] = json!(tag_url("Outro/Repo", "v0.16.0").unwrap());
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["tag_name"] = json!("latest");
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["digest"] = json!(null);
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["digest"] = json!("sha256:1234");
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["digest"] = json!("md5:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["browser_download_url"] = json!(format!("https://evil.test/Dono/Repo/releases/download/v0.16.0/{}", ASSET_ATUALIZACAO));
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["name"] = json!("SomethingElse.exe");
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"] = json!([]);
        assert!(parse_release_json(&v, repo).is_err());
        let mut v = release_json(repo);
        v["assets"][1]["size"] = json!(MAX_DOWNLOAD_BYTES + 1);
        assert!(parse_release_json(&v, repo).is_err());
        // Digest comparison is case-insensitive.
        let mut v = release_json(repo);
        let upper = format!("sha256:{}", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
        v["assets"][1]["digest"] = json!(upper);
        assert!(parse_release_json(&v, repo).is_ok());
    }

    #[test]
    fn verifica_sha256_de_arquivo() {
        let d = temp_dir("sha");
        let f = d.join("abc.bin");
        fs::write(&f, b"abc").unwrap();
        assert!(verificar_sha256(&f, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());
        assert!(verificar_sha256(&f, "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_ok());
        assert!(verificar_sha256(&f, "0000000000000000000000000000000000000000000000000000000000000000").is_err());
        assert!(verificar_sha256(&f, "not-a-digest").is_err());
        assert!(verificar_sha256(&d.join("missing.bin"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn troca_executavel_e_faz_rollback() {
        let d = temp_dir("swap");
        let current = d.join("Tele2Drive-Public-Portable.exe");
        let staged = d.join("staged.exe");
        fs::write(&current, b"old-version").unwrap();
        fs::write(&staged, b"new-version").unwrap();
        let old = trocar_exe(&staged, &current).unwrap();
        assert_eq!(fs::read(&current).unwrap(), b"new-version");
        assert_eq!(fs::read(&old).unwrap(), b"old-version");
        assert!(old.file_name().unwrap().to_string_lossy().starts_with("Tele2Drive-Public-Portable.exe.old-"));
        // Cleanup deletes the backup, keeps the current exe and unrelated files.
        fs::write(d.join("unrelated.txt"), b"keep").unwrap();
        fs::write(d.join("outro.exe.old"), b"keep").unwrap();
        fs::write(d.join("Tele2Drive-Public-Portable.exe.old"), b"old").unwrap();
        fs::write(d.join("Tele2Drive-Public-Portable.exe.update.tmp-1"), b"tmp").unwrap();
        let n = cleanup_old_versions(&d);
        assert_eq!(n, 3);
        assert!(current.exists());
        assert!(!old.exists());
        assert!(d.join("unrelated.txt").exists());
        assert!(d.join("outro.exe.old").exists());
        assert!(!d.join("Tele2Drive-Public-Portable.exe.old").exists());
        assert!(!d.join("Tele2Drive-Public-Portable.exe.update.tmp-1").exists());

        // Failed publish must restore the old executable and remove staged temps.
        fs::write(&current, b"old-version-2").unwrap();
        fs::write(&staged, b"bad-version").unwrap();
        let antes: Vec<String> = fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(trocar_exe_com(&staged, &current, true).is_err());
        assert_eq!(fs::read(&current).unwrap(), b"old-version-2");
        let depois: Vec<String> = fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        let mut a = antes.clone();
        let mut b = depois.clone();
        a.sort();
        b.sort();
        assert_eq!(a, b, "rollback must not leave temp or old files behind");

        // Missing inputs are refused without touching anything.
        assert!(trocar_exe(&d.join("missing"), &current).is_err());
        assert!(trocar_exe(&staged, &d.join("missing.exe")).is_err());
        assert!(trocar_exe(&staged, &staged).is_err());
        assert_eq!(fs::read(&current).unwrap(), b"old-version-2");
        let _ = fs::remove_dir_all(&d);
    }
}
