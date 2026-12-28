// GitHub release check (port of src/atualizacao.js): asks for the newest published release.
const API_URL: &str = "https://api.github.com/repos/Artleboss2/Tele2Drive/releases/latest";
const URL_PREFIX: &str = "https://github.com/Artleboss2/Tele2Drive/releases/tag/";

pub fn buscar_release() -> Result<(String, String), String> {
    let resp = ureq::get(API_URL)
        .set("User-Agent", "Tele2Drive-update-check")
        .set("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(15))
        .call()
        .map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {}", code),
            ureq::Error::Transport(t) => format!("network error: {}", t),
        })?;
    let txt = resp.into_string().map_err(|_| "invalid JSON".to_string())?;
    let v: serde_json::Value = serde_json::from_str(&txt).map_err(|_| "invalid JSON".to_string())?;
    if v.get("draft").and_then(|d| d.as_bool()).unwrap_or(false) || v.get("prerelease").and_then(|p| p.as_bool()).unwrap_or(false) {
        return Err("latest release is a draft or prerelease".into());
    }
    let tag = v.get("tag_name").and_then(|t| t.as_str()).unwrap_or("").to_string();
    if crate::util::parse_ver(&tag).is_none() { return Err(format!("unexpected tag: {}", tag)); }
    let url = v.get("html_url").and_then(|u| u.as_str()).map(|s| s.to_string()).unwrap_or_else(|| format!("{}{}", URL_PREFIX, tag));
    Ok((tag, url))
}
