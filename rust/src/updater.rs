// GitHub release check (port of src/atualizacao.js): asks for the newest published release.
const API_URL: &str = "https://api.github.com/repos/Artleboss2/Tele2Drive/releases/latest";
const URL_PREFIX: &str = "https://github.com/Artleboss2/Tele2Drive/releases/tag/";

fn tag_seguro(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Only the project's own release tag URLs are accepted. The tail must be a simple release tag,
/// so shell metacharacters, queries, fragments and foreign hosts are refused.
pub fn url_release_valida(url: &str) -> bool {
    let Some(tail) = url.strip_prefix(URL_PREFIX) else { return false };
    tag_seguro(tail)
}

fn fallback_url(tag: &str) -> Result<String, String> {
    if crate::util::parse_ver(tag).is_none() || !tag_seguro(tag) {
        return Err(format!("unexpected tag: {}", tag));
    }
    let url = format!("{}{}", URL_PREFIX, tag);
    if !url_release_valida(&url) { return Err(format!("unexpected tag: {}", tag)); }
    Ok(url)
}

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
    let fallback = fallback_url(&tag)?;
    // Never store an unvalidated API link: use it only when it passes the strict allowlist.
    let url = v.get("html_url").and_then(|u| u.as_str())
        .filter(|u| url_release_valida(u))
        .map(|s| s.to_string())
        .unwrap_or(fallback);
    Ok((tag, url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_urls_are_strictly_checked() {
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
    fn fallback_url_rejects_bad_tags() {
        assert_eq!(fallback_url("v0.16.0").unwrap(), "https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0");
        assert!(fallback_url("v0.16.0&calc").is_err());
        assert!(fallback_url("v0.16.0?x=1").is_err());
        assert!(fallback_url("latest").is_err());
    }
}
