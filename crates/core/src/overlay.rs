//! Overlays fetched from the network (a GitHub raw URL, a gist, any web
//! server) or a local file, cached on disk so the VPN starts offline.
//!
//! A remote overlay can change anything in the config except the settings the
//! daemon forces, so only add sources you trust.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_yaml::Value;
use sha2::{Digest, Sha256};

const USER_AGENT: &str = concat!("conchy-vpnx/", env!("CARGO_PKG_VERSION"));

/// Stable 16-hex-char identifier derived from the overlay URL.
pub fn overlay_id(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Where the copy of `url` is kept inside `dir`.
pub fn cache_path(dir: &Path, url: &str) -> PathBuf {
    dir.join(format!("{}.yaml", overlay_id(url)))
}

/// Redacted URL safe for D-Bus and CLI output: keeps scheme + host (+ port)
/// and masked path (`…/<filename>`), stripping credentials, query params and
/// secret intermediate path segments.
pub fn redact_url(url: &str) -> String {
    if let Some(path) = url.strip_prefix("file://") {
        let file = path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("overlay");
        return format!("file:///…/{file}");
    }
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let scheme = u.scheme();
            let host = u.host_str().unwrap_or("?");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let file = u
                .path_segments()
                .and_then(|mut s| s.next_back())
                .filter(|f| !f.is_empty());
            match file {
                Some(f) => format!("{scheme}://{host}{port}/…/{f}"),
                None => format!("{scheme}://{host}{port}"),
            }
        }
        Err(_) => "redacted-overlay".to_owned(),
    }
}

/// Short name for messages: host and file name, never the query string
/// (private links carry tokens there).
pub fn label(url: &str) -> String {
    if let Some(path) = url.strip_prefix("file://") {
        return path.to_owned();
    }
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let file = u
                .path_segments()
                .and_then(|mut s| s.next_back())
                .filter(|f| !f.is_empty())
                .unwrap_or("");
            format!("{}/…/{file}", u.host_str().unwrap_or("?"))
        }
        Err(_) => "overlay".to_owned(),
    }
}

/// File name of the overlay, for lists.
pub fn file_name(url: &str) -> String {
    let path = match url.strip_prefix("file://") {
        Some(p) => p.to_owned(),
        None => reqwest::Url::parse(url)
            .map(|u| u.path().to_owned())
            .unwrap_or_default(),
    };
    path.rsplit('/')
        .find(|s| !s.is_empty())
        .unwrap_or("overlay")
        .to_owned()
}

/// Where it comes from: the host, or "local file".
pub fn source(url: &str) -> String {
    if url.starts_with("file://") {
        return "local file".to_owned();
    }
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "?".to_owned())
}

/// Secret bearer tokens for private remote overlays, stored in `0600` JSON
/// keyed by [`overlay_id`].
#[derive(Debug, Clone, Default)]
pub struct OverlayTokens(HashMap<String, String>);

impl OverlayTokens {
    pub fn load(path: &Path) -> Self {
        let map = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<HashMap<String, String>>(&b).ok())
            .unwrap_or_default();
        Self(map)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.0)?;
        crate::paths::write_atomic_secret(path, &bytes)
            .with_context(|| format!("saving {}", path.display()))
    }

    pub fn get_for_url(&self, url: &str) -> Option<&str> {
        self.0.get(&overlay_id(url)).map(String::as_str)
    }

    pub fn has_for_url(&self, url: &str) -> bool {
        self.0
            .get(&overlay_id(url))
            .is_some_and(|t| !t.trim().is_empty())
    }

    pub fn set_for_url(&mut self, url: &str, token: &str) {
        let id = overlay_id(url);
        let token = token.trim();
        if token.is_empty() {
            self.0.remove(&id);
        } else {
            self.0.insert(id, token.to_owned());
        }
    }

    pub fn remove_for_url(&mut self, url: &str) -> bool {
        self.0.remove(&overlay_id(url)).is_some()
    }
}

/// Download `url` (or read `file://`), check it is an overlay and save it.
/// When `bearer_token` is provided, sends `Authorization: Bearer <token>`.
pub async fn fetch(url: &str, dest: &Path, bearer_token: Option<&str>) -> Result<()> {
    let text = if let Some(path) = url.strip_prefix("file://") {
        tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("reading {path}"))?
    } else {
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let mut req = client.get(url);
        if let Some(token) = bearer_token.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.bearer_auth(token);
        }
        // Private links carry tokens: keep the URL out of errors and logs.
        let resp = req
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("downloading")?;
        let status = resp.status();
        if !status.is_success() {
            bail!("server answered {status}");
        }
        resp.text().await.map_err(reqwest::Error::without_url)?
    };
    parse(&text)?;
    crate::paths::write_atomic_secret(dest, text.as_bytes())
        .with_context(|| format!("saving {}", dest.display()))
}

/// An overlay is a YAML mapping (or empty).
pub fn parse(text: &str) -> Result<Value> {
    let value: Value = serde_yaml::from_str(text).context("not valid YAML")?;
    match value {
        Value::Mapping(_) | Value::Null => Ok(value),
        // An HTML error page or a link list instead of the file.
        _ => bail!("not an overlay (expected a YAML mapping)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn label_hides_tokens() {
        assert_eq!(
            label("https://raw.githubusercontent.com/me/rules/main/overlay.yaml?token=SECRET"),
            "raw.githubusercontent.com/…/overlay.yaml"
        );
        assert_eq!(label("file:///home/me/o.yaml"), "/home/me/o.yaml");
    }

    #[test]
    fn redact_url_strips_credentials_query_and_secret_path() {
        assert_eq!(
            redact_url(
                "https://user:pass@raw.githubusercontent.com/org/secret-repo/main/rules.yaml?token=ABC123#frag"
            ),
            "https://raw.githubusercontent.com/…/rules.yaml"
        );
        assert_eq!(
            redact_url("https://example.com:8443/secret/token/file.yaml?k=v"),
            "https://example.com:8443/…/file.yaml"
        );
        assert_eq!(
            redact_url("file:///home/alice/private/work.yaml"),
            "file:///…/work.yaml"
        );
        let r = redact_url(
            "https://alice:secretpw@gist.githubusercontent.com/u/SECRETGIST/raw/o.yaml?t=1",
        );
        assert!(!r.contains("SECRETGIST"));
        assert!(!r.contains("alice"));
        assert!(!r.contains("secretpw"));
        assert!(!r.contains("t=1"));
    }

    #[test]
    fn overlay_tokens_saved_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg/overlay-tokens.json");
        let url = "https://raw.githubusercontent.com/me/private/main/overlay.yaml";
        let mut tokens = OverlayTokens::default();
        tokens.set_for_url(url, "ghp_secret_token");
        tokens.save(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded = OverlayTokens::load(&path);
        assert_eq!(loaded.get_for_url(url), Some("ghp_secret_token"));
        assert!(loaded.has_for_url(url));
    }

    #[test]
    fn name_and_source() {
        let url = "https://raw.githubusercontent.com/me/rules/main/work.yaml?token=X";
        assert_eq!(file_name(url), "work.yaml");
        assert_eq!(source(url), "raw.githubusercontent.com");
        assert_eq!(file_name("file:///home/me/rules/o.yaml"), "o.yaml");
        assert_eq!(source("file:///home/me/rules/o.yaml"), "local file");
        assert_eq!(file_name("https://example.com/"), "overlay");
    }

    #[test]
    fn cache_is_per_url() {
        let dir = Path::new("/c");
        assert_eq!(cache_path(dir, "a"), cache_path(dir, "a"));
        assert_ne!(cache_path(dir, "a"), cache_path(dir, "b"));
    }

    #[test]
    fn only_mappings_are_overlays() {
        assert!(parse("prepend-rules: []").is_ok());
        assert!(parse("").is_ok());
        assert!(parse("<html>404</html>").is_err());
        assert!(parse("- a\n- b").is_err());
    }
}
