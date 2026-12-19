//! System proxy for `proxy` mode (D-Bus activation, systemd user manager,
//! GNOME/GTK settings) and Docker CLI/daemon proxy sync for both `tun` and
//! `proxy` modes (since `mihomo` always listens on `127.0.0.1:<mixed_port>`).
//!
//! Programs that are already running keep their old environment.

use std::collections::HashMap;
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value as Json};
use tokio::process::Command;
use zbus::Connection;

const DOCKER_NO_PROXY: &str = "localhost,127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16";
const DOCKER_MANAGED_MARKER: &str = "_conchy_vpnx_managed";
const DOCKER_PROXY_HELPER: &str = "/usr/libexec/conchy-docker-proxy";
const DOCKER_HELPER_TIMEOUT: Duration = Duration::from_secs(5);

const ENV_VARS: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

fn values(port: u16) -> Vec<(&'static str, String)> {
    let http = format!("http://127.0.0.1:{port}");
    let socks = format!("socks5://127.0.0.1:{port}");
    let no = "localhost,127.0.0.1,::1".to_owned();
    ENV_VARS
        .iter()
        .map(|&k| {
            let v = match k {
                "all_proxy" | "ALL_PROXY" => socks.clone(),
                "no_proxy" | "NO_PROXY" => no.clone(),
                _ => http.clone(),
            };
            (k, v)
        })
        .collect()
}

/// GNOME proxy keys the daemon changes, restored on [`clear`].
const GSETTINGS_KEYS: &[(&str, &str)] = &[
    ("org.gnome.system.proxy", "mode"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];

/// The user's own GNOME proxy settings from before [`set`].
#[derive(Debug, Default)]
pub struct Saved(Vec<(&'static str, &'static str, String)>);

pub async fn set(conn: &Connection, port: u16) -> Saved {
    let vars = values(port);
    update_dbus(conn, vars.iter().map(|(k, v)| (*k, v.as_str())).collect()).await;
    let assignments: Vec<String> = vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
    systemd(conn, "SetEnvironment", assignments).await;

    let saved = save_gsettings(port).await;
    let port = port.to_string();
    for (schema, key) in GSETTINGS_KEYS {
        let value = match *key {
            "mode" => "manual",
            "host" => "127.0.0.1",
            _ => &port,
        };
        gsettings(&["set", schema, key, value]).await;
    }
    saved
}

pub async fn clear(conn: &Connection, saved: Option<Saved>) {
    // dbus-daemon cannot unset activation variables; empty means "no proxy".
    update_dbus(conn, ENV_VARS.iter().map(|&k| (k, "")).collect()).await;
    systemd(
        conn,
        "UnsetEnvironment",
        ENV_VARS.iter().map(|k| k.to_string()).collect(),
    )
    .await;
    match saved {
        Some(Saved(values)) if !values.is_empty() => {
            // Mode last, so the proxy never points at a half-restored address.
            for (schema, key, value) in values.iter().rev() {
                gsettings(&["set", schema, key, value]).await;
            }
        }
        // Unknown (the daemon restarted while up): just switch it off.
        _ => {
            gsettings(&["set", "org.gnome.system.proxy", "mode", "none"]).await;
        }
    }
}

async fn save_gsettings(port: u16) -> Saved {
    let mut values = Vec::new();
    for &(schema, key) in GSETTINGS_KEYS {
        match gsettings(&["get", schema, key]).await {
            Some(v) => values.push((schema, key, v)),
            None => return Saved::default(),
        }
    }
    // Left over from a crash of ours: that is not the user's setting.
    let ours = |schema: &str, key: &str, v: &str| {
        values
            .iter()
            .any(|(s, k, x)| *s == schema && *k == key && x == v)
    };
    if ours("org.gnome.system.proxy", "mode", "'manual'")
        && ours("org.gnome.system.proxy.http", "host", "'127.0.0.1'")
        && ours("org.gnome.system.proxy.http", "port", &port.to_string())
    {
        values[0].2 = "'none'".to_owned();
    }
    Saved(values)
}

async fn update_dbus(conn: &Connection, vars: HashMap<&str, &str>) {
    let r = conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "UpdateActivationEnvironment",
            &(vars,),
        )
        .await;
    if let Err(e) = r {
        tracing::debug!("UpdateActivationEnvironment failed: {e}");
    }
}

/// No-op without a systemd user manager (e.g. on Void with runit).
async fn systemd(conn: &Connection, method: &str, arg: Vec<String>) {
    let r = conn
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            method,
            &(arg,),
        )
        .await;
    if let Err(e) = r {
        tracing::debug!("systemd {method} skipped: {e}");
    }
}

/// Run `gsettings <args>`; returns stdout on success. Values are GVariant
/// text (`'none'`, `7890`), which `gsettings set` accepts back as is.
async fn gsettings(args: &[&str]) -> Option<String> {
    // Capture stderr: without dconf, gsettings warns on every call.
    match Command::new("gsettings").args(args).output().await {
        Ok(out) if out.status.success() && out.stderr.is_empty() => {
            Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        }
        Ok(out) => {
            tracing::debug!(
                "gsettings {args:?}: {} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            None
        }
        Err(e) => {
            tracing::debug!("gsettings unavailable: {e}");
            None
        }
    }
}

/// Configure Docker CLI (`~/.docker/config.json`) and, if present, the system
/// Docker daemon helper (`/usr/libexec/conchy-docker-proxy`) to use mihomo's
/// loopback mixed proxy port. Best-effort: never fails VPN startup.
pub async fn set_docker(port: u16) {
    let state_path = docker_proxy_state_path();
    if let Some(path) = docker_config_path() {
        if let Err(e) = enable_docker_cli_config_at(&path, state_path.as_deref(), port) {
            tracing::warn!(
                "failed to sync Docker CLI proxy in {}: {e:#}",
                path.display()
            );
        }
    }
    let port_str = port.to_string();
    run_docker_proxy_helper(&["enable", &port_str]).await;
}

/// Remove conchy-vpnx-managed proxy settings from Docker CLI (`~/.docker/config.json`)
/// and invoke `/usr/libexec/conchy-docker-proxy disable` when installed.
/// Best-effort: never fails VPN shutdown.
pub async fn clear_docker(port: Option<u16>) {
    let state_path = docker_proxy_state_path();
    if let Some(path) = docker_config_path() {
        if let Err(e) = disable_docker_cli_config_at(&path, state_path.as_deref(), port) {
            tracing::warn!(
                "failed to clear Docker CLI proxy in {}: {e:#}",
                path.display()
            );
        }
    }
    run_docker_proxy_helper(&["disable"]).await;
}

fn docker_config_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("config.json"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".docker/config.json"))
}

fn docker_proxy_state_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Some(dir.join("conchy-vpnx/docker-proxy-port"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local/state/conchy-vpnx/docker-proxy-port"))
}

fn read_tracked_docker_port(state_path: &Path) -> Option<u16> {
    fs::read_to_string(state_path)
        .ok()?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0)
}

fn write_tracked_docker_port(state_path: &Path, port: u16) -> Result<()> {
    if let Some(parent) = state_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let name = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("docker-proxy-port");
    let tmp = state_path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(format!("{port}\n").as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, state_path).with_context(|| format!("replacing {}", state_path.display()))?;
    Ok(())
}

fn remove_tracked_docker_port(state_path: Option<&Path>) {
    if let Some(path) = state_path {
        let _ = fs::remove_file(path);
    }
}

fn enable_docker_cli_config_at(path: &Path, state_path: Option<&Path>, port: u16) -> Result<()> {
    let mut root = read_docker_config_object(path)?;
    let tracked_port = state_path.and_then(read_tracked_docker_port);

    let proxies_obj = match root.get("proxies") {
        None | Some(Json::Null) => Map::new(),
        Some(Json::Object(map)) => map.clone(),
        Some(_) => bail!("existing 'proxies' field is not a JSON object"),
    };

    if let Some(existing_default) = proxies_obj.get("default") {
        if let Some(map) = existing_default.as_object() {
            if !map.is_empty() && !is_our_managed_proxy(map, None, tracked_port) {
                tracing::warn!(
                    "preserving existing manual Docker proxy configuration in {}",
                    path.display()
                );
                return Ok(());
            }
        } else if !existing_default.is_null() {
            bail!("existing 'proxies.default' field is not a JSON object");
        }
    }

    let proxy_url = format!("http://127.0.0.1:{port}");
    let mut proxies_obj = proxies_obj;
    proxies_obj.insert(
        "default".to_owned(),
        json!({
            "httpProxy": proxy_url,
            "httpsProxy": proxy_url,
            "noProxy": DOCKER_NO_PROXY,
            DOCKER_MANAGED_MARKER: true,
        }),
    );
    root.insert("proxies".to_owned(), Json::Object(proxies_obj));

    write_json_atomic(path, &Json::Object(root))?;
    if let Some(sp) = state_path {
        write_tracked_docker_port(sp, port)?;
    }
    Ok(())
}

fn disable_docker_cli_config_at(
    path: &Path,
    state_path: Option<&Path>,
    expected_port: Option<u16>,
) -> Result<()> {
    let tracked_port = state_path.and_then(read_tracked_docker_port);
    let should_clear_state = expected_port.is_none() || expected_port == tracked_port;

    if !path.exists() {
        if should_clear_state {
            remove_tracked_docker_port(state_path);
        }
        return Ok(());
    }
    let mut root = read_docker_config_object(path)?;
    let Some(proxies) = root.get_mut("proxies").and_then(Json::as_object_mut) else {
        if should_clear_state {
            remove_tracked_docker_port(state_path);
        }
        return Ok(());
    };
    let should_remove = proxies
        .get("default")
        .and_then(Json::as_object)
        .is_some_and(|default| is_our_managed_proxy(default, expected_port, tracked_port));
    if !should_remove {
        if should_clear_state {
            remove_tracked_docker_port(state_path);
        }
        return Ok(());
    }

    proxies.remove("default");
    if proxies.is_empty() {
        root.remove("proxies");
    }
    write_json_atomic(path, &Json::Object(root))?;
    remove_tracked_docker_port(state_path);
    Ok(())
}

fn is_our_managed_proxy(
    default: &Map<String, Json>,
    expected_port: Option<u16>,
    tracked_port: Option<u16>,
) -> bool {
    let Some(http_proxy) = default.get("httpProxy").and_then(Json::as_str) else {
        return false;
    };
    if default.get(DOCKER_MANAGED_MARKER).and_then(Json::as_bool) == Some(true) {
        return match expected_port {
            Some(port) => http_proxy == format!("http://127.0.0.1:{port}"),
            None => http_proxy.starts_with("http://127.0.0.1:"),
        };
    }
    // Marker absent (e.g. stripped when `docker login` re-serializes ProxyConfig).
    // Recognize our entry using the tracked state-file port and exact managed noProxy.
    let Some(state_port) = tracked_port else {
        return false;
    };
    if let Some(exp) = expected_port {
        if exp != state_port {
            return false;
        }
    }
    http_proxy == format!("http://127.0.0.1:{state_port}")
        && default.get("noProxy").and_then(Json::as_str) == Some(DOCKER_NO_PROXY)
}

fn read_docker_config_object(path: &Path) -> Result<Map<String, Json>> {
    match fs::read_to_string(path) {
        Ok(raw) if raw.trim().is_empty() => Ok(Map::new()),
        Ok(raw) => {
            let parsed: Json = serde_json::from_str(&raw)
                .with_context(|| format!("{} is not valid JSON", path.display()))?;
            match parsed {
                Json::Object(map) => Ok(map),
                _ => bail!("{} must contain a top-level JSON object", path.display()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn write_json_atomic(path: &Path, value: &Json) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let mode = fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.json");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

async fn run_docker_proxy_helper(args: &[&str]) {
    let helper = Path::new(DOCKER_PROXY_HELPER);
    if !is_executable_file(helper) {
        return;
    }
    let mut cmd = Command::new("sudo");
    cmd.arg("-n").arg(helper).args(args);
    cmd.kill_on_drop(true);
    match tokio::time::timeout(DOCKER_HELPER_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            tracing::debug!("conchy-docker-proxy {args:?} succeeded");
        }
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            tracing::warn!(
                "conchy-docker-proxy {args:?} exited with {}: {}",
                out.status,
                stderr.trim()
            );
        }
        Ok(Err(e)) => {
            tracing::warn!("failed to run sudo conchy-docker-proxy {args:?}: {e}");
        }
        Err(_) => {
            tracing::warn!("conchy-docker-proxy {args:?} timed out");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_cli_config_creates_merges_updates_and_clears_managed_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join(".docker/config.json");
        let state = dir.path().join("state/conchy-vpnx/docker-proxy-port");

        // 1. Seed existing Docker config with auths, credsStore, and another proxy profile.
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        fs::write(
            &cfg,
            r#"{
  "auths": { "https://index.docker.io/v1/": { "auth": "dXNlcjpwYXNz" } },
  "credsStore": "secretservice",
  "proxies": {
    "remote-daemon": { "httpProxy": "http://10.0.0.2:3128" }
  }
}
"#,
        )
        .unwrap();

        // 2. Enable sets proxies.default with marker while preserving all existing keys.
        enable_docker_cli_config_at(&cfg, Some(&state), 7890).unwrap();
        assert_eq!(read_tracked_docker_port(&state), Some(7890));
        let after_enable: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(after_enable["credsStore"], "secretservice");
        assert_eq!(
            after_enable["auths"]["https://index.docker.io/v1/"]["auth"],
            "dXNlcjpwYXNz"
        );
        assert_eq!(
            after_enable["proxies"]["remote-daemon"]["httpProxy"],
            "http://10.0.0.2:3128"
        );
        assert_eq!(
            after_enable["proxies"]["default"]["httpProxy"],
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            after_enable["proxies"]["default"]["httpsProxy"],
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            after_enable["proxies"]["default"]["noProxy"],
            DOCKER_NO_PROXY
        );
        assert_eq!(
            after_enable["proxies"]["default"][DOCKER_MANAGED_MARKER],
            true
        );

        // 3. Port change updates proxies.default cleanly.
        enable_docker_cli_config_at(&cfg, Some(&state), 7891).unwrap();
        assert_eq!(read_tracked_docker_port(&state), Some(7891));
        let after_port_change: Json =
            serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            after_port_change["proxies"]["default"]["httpProxy"],
            "http://127.0.0.1:7891"
        );

        // 4. Disable with mismatched port does not remove it or its state file.
        disable_docker_cli_config_at(&cfg, Some(&state), Some(7890)).unwrap();
        let after_wrong_port: Json =
            serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(after_wrong_port["proxies"].get("default").is_some());
        assert_eq!(read_tracked_docker_port(&state), Some(7891));

        // 5. Disable with matching port removes proxies.default while preserving remote-daemon.
        disable_docker_cli_config_at(&cfg, Some(&state), Some(7891)).unwrap();
        assert!(!state.exists());
        let after_disable: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(after_disable["proxies"].get("default").is_none());
        assert_eq!(
            after_disable["proxies"]["remote-daemon"]["httpProxy"],
            "http://10.0.0.2:3128"
        );
        assert_eq!(after_disable["credsStore"], "secretservice");
    }

    #[test]
    fn docker_cli_config_removes_empty_proxies_object_and_creates_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("docker/config.json");
        let state = dir.path().join("state/docker-proxy-port");

        // Disable on non-existent file is a no-op and does not create it.
        disable_docker_cli_config_at(&cfg, Some(&state), Some(7890)).unwrap();
        assert!(!cfg.exists());

        // Enable creates parent dir and file cleanly.
        enable_docker_cli_config_at(&cfg, Some(&state), 7890).unwrap();
        assert!(cfg.is_file());
        assert_eq!(read_tracked_docker_port(&state), Some(7890));

        // Disable removes proxies.default, the now-empty proxies object, and the state file.
        disable_docker_cli_config_at(&cfg, Some(&state), Some(7890)).unwrap();
        let parsed: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(parsed.get("proxies").is_none());
        assert!(!state.exists());
    }

    #[test]
    fn docker_cli_config_never_clobbers_manual_user_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        let state = dir.path().join("state/docker-proxy-port");
        fs::write(
            &cfg,
            r#"{
  "proxies": {
    "default": {
      "httpProxy": "http://corp-proxy.local:3128",
      "httpsProxy": "http://corp-proxy.local:3128"
    }
  }
}
"#,
        )
        .unwrap();

        enable_docker_cli_config_at(&cfg, Some(&state), 7890).unwrap();
        assert!(!state.exists());
        let after_enable: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            after_enable["proxies"]["default"]["httpProxy"],
            "http://corp-proxy.local:3128"
        );
        assert!(after_enable["proxies"]["default"]
            .get(DOCKER_MANAGED_MARKER)
            .is_none());

        disable_docker_cli_config_at(&cfg, Some(&state), Some(7890)).unwrap();
        let after_disable: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            after_disable["proxies"]["default"]["httpProxy"],
            "http://corp-proxy.local:3128"
        );

        // Startup crash-recovery cleanup (`None`) also preserves manual proxies.
        disable_docker_cli_config_at(&cfg, Some(&state), None).unwrap();
        let after_startup: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            after_startup["proxies"]["default"]["httpProxy"],
            "http://corp-proxy.local:3128"
        );
    }

    #[test]
    fn docker_login_stripping_marker_still_clears_on_shutdown_and_port_update() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join(".docker/config.json");
        let state = dir.path().join("state/conchy-vpnx/docker-proxy-port");

        enable_docker_cli_config_at(&cfg, Some(&state), 7890).unwrap();
        assert_eq!(read_tracked_docker_port(&state), Some(7890));

        // Simulate `docker login` re-serializing ProxyConfig without `_conchy_vpnx_managed`
        // while adding registry auth credentials.
        fs::write(
            &cfg,
            json!({
                "auths": { "https://index.docker.io/v1/": { "auth": "dG9rZW4=" } },
                "proxies": {
                    "default": {
                        "httpProxy": "http://127.0.0.1:7890",
                        "httpsProxy": "http://127.0.0.1:7890",
                        "noProxy": DOCKER_NO_PROXY,
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Port update still recognizes our stripped entry and re-applies the marker + new port.
        enable_docker_cli_config_at(&cfg, Some(&state), 7892).unwrap();
        assert_eq!(read_tracked_docker_port(&state), Some(7892));
        let updated: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            updated["proxies"]["default"]["httpProxy"],
            "http://127.0.0.1:7892"
        );
        assert_eq!(updated["proxies"]["default"][DOCKER_MANAGED_MARKER], true);

        // Simulate `docker login` stripping `_conchy_vpnx_managed` again before VPN shutdown.
        fs::write(
            &cfg,
            json!({
                "auths": { "https://index.docker.io/v1/": { "auth": "dG9rZW4=" } },
                "proxies": {
                    "default": {
                        "httpProxy": "http://127.0.0.1:7892",
                        "httpsProxy": "http://127.0.0.1:7892",
                        "noProxy": DOCKER_NO_PROXY,
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        disable_docker_cli_config_at(&cfg, Some(&state), Some(7892)).unwrap();
        assert!(!state.exists());
        let after_disable: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(after_disable.get("proxies").is_none());
        assert_eq!(
            after_disable["auths"]["https://index.docker.io/v1/"]["auth"],
            "dG9rZW4="
        );
    }

    #[test]
    fn startup_crash_recovery_clears_stale_proxy_with_or_without_marker() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join(".docker/config.json");
        let state = dir.path().join("state/conchy-vpnx/docker-proxy-port");

        // Case 1: Daemon crashed (SIGKILL) with marker intact.
        enable_docker_cli_config_at(&cfg, Some(&state), 7890).unwrap();
        disable_docker_cli_config_at(&cfg, Some(&state), None).unwrap();
        assert!(!state.exists());
        let after_marked: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(after_marked.get("proxies").is_none());

        // Case 2: `docker login` stripped the marker AND then the daemon crashed (SIGKILL).
        enable_docker_cli_config_at(&cfg, Some(&state), 7895).unwrap();
        fs::write(
            &cfg,
            json!({
                "proxies": {
                    "default": {
                        "httpProxy": "http://127.0.0.1:7895",
                        "httpsProxy": "http://127.0.0.1:7895",
                        "noProxy": DOCKER_NO_PROXY,
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        disable_docker_cli_config_at(&cfg, Some(&state), None).unwrap();
        assert!(!state.exists());
        let after_stripped: Json =
            serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(after_stripped.get("proxies").is_none());

        // Case 3: Manual proxy using same port with different noProxy is never removed.
        enable_docker_cli_config_at(&cfg, Some(&state), 7895).unwrap();
        fs::write(
            &cfg,
            json!({
                "proxies": {
                    "default": {
                        "httpProxy": "http://127.0.0.1:7895",
                        "httpsProxy": "http://127.0.0.1:7895",
                        "noProxy": "localhost",
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        disable_docker_cli_config_at(&cfg, Some(&state), None).unwrap();
        let preserved: Json = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            preserved["proxies"]["default"]["httpProxy"],
            "http://127.0.0.1:7895"
        );
        assert_eq!(preserved["proxies"]["default"]["noProxy"], "localhost");
    }
}
