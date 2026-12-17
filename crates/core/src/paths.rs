//! Where conchy-vpnx keeps its files.
//!
//! ```text
//! $XDG_CONFIG_HOME/conchy/vpnx.kdl              settings
//! $XDG_CONFIG_HOME/conchy/vpnx/subscription.url (legacy)
//! $XDG_CONFIG_HOME/conchy/vpnx/overlay.yaml     user rules
//! $XDG_CONFIG_HOME/conchy/vpnx/overlay-tokens.json (0600)
//! $XDG_DATA_HOME/conchy/vpnx/profiles.json      multi-profile metadata
//! $XDG_DATA_HOME/conchy/vpnx/profiles/<id>/     per-profile url (0600) & subscription.yaml (0600)
//! $XDG_DATA_HOME/conchy/vpnx/mihomo/            mihomo home (config.yaml, geodata)
//! $XDG_RUNTIME_DIR/conchy-vpnx/mihomo.sock      mihomo controller (0700 dir)
//! ```

use std::env;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let home = env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
        let xdg = |var: &str, fallback: &str| {
            env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(fallback))
        };
        let config = xdg("XDG_CONFIG_HOME", ".config").join("conchy");
        let runtime_dir = match env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            Some(rt) => rt.join("conchy-vpnx"),
            None => env::temp_dir().join(format!("conchy-vpnx-{}", current_uid())),
        };
        Self {
            settings: config.join("vpnx.kdl"),
            config_dir: config.join("vpnx"),
            data_dir: xdg("XDG_DATA_HOME", ".local/share").join("conchy/vpnx"),
            runtime_dir,
        }
    }

    /// Create `runtime_dir` with mode `0700` and verify it is owned by the current UID.
    pub fn ensure_runtime_dir(&self) -> io::Result<()> {
        ensure_private_dir(&self.runtime_dir)
    }

    pub fn subscription_url(&self) -> PathBuf {
        self.config_dir.join("subscription.url")
    }
    pub fn overlay(&self) -> PathBuf {
        self.config_dir.join("overlay.yaml")
    }
    pub fn overlay_tokens(&self) -> PathBuf {
        self.config_dir.join("overlay-tokens.json")
    }
    pub fn subscription(&self) -> PathBuf {
        self.data_dir.join("subscription.yaml")
    }
    /// Cached copies of remote overlays.
    pub fn overlay_cache(&self) -> PathBuf {
        self.data_dir.join("overlays")
    }
    /// Title, traffic and expiry from the last download (legacy single-profile).
    pub fn subscription_meta(&self) -> PathBuf {
        self.data_dir.join("subscription.meta.json")
    }
    /// Multi-subscription profile metadata (`profiles.json`).
    pub fn profiles_meta(&self) -> PathBuf {
        self.data_dir.join("profiles.json")
    }
    pub fn profiles_dir(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }
    pub fn profile_dir(&self, id: &str) -> PathBuf {
        self.profiles_dir().join(id)
    }
    pub fn profile_url(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("url")
    }
    pub fn profile_yaml(&self, id: &str) -> PathBuf {
        self.profile_dir(id).join("subscription.yaml")
    }
    pub fn mihomo_home(&self) -> PathBuf {
        self.data_dir.join("mihomo")
    }
    pub fn mihomo_config(&self) -> PathBuf {
        self.mihomo_home().join("config.yaml")
    }
    pub fn mihomo_config_prev(&self) -> PathBuf {
        self.mihomo_home().join("config.prev.yaml")
    }
    pub fn controller_socket(&self) -> PathBuf {
        self.runtime_dir.join("mihomo.sock")
    }
    /// Per-network cached working DPI strategy (`dpi-cache.json`).
    pub fn dpi_cache(&self) -> PathBuf {
        self.data_dir.join("dpi-cache.json")
    }
    /// Optional user-defined strategies file (`zapret-strategies.toml`).
    pub fn dpi_strategies_file(&self) -> PathBuf {
        self.config_dir.join("zapret-strategies.toml")
    }
    /// Temporary strategy args file passed to `conchy-vpnx-dpi start`.
    pub fn dpi_args_file(&self) -> PathBuf {
        self.runtime_dir.join("dpi-strategy.args")
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Ensure `dir` exists as a real directory (not a symlink) owned by the current
/// UID with mode `0700`.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular directory", dir.display()),
        ));
    }
    let uid = current_uid();
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{} is owned by uid {}, expected {}",
                dir.display(),
                meta.uid(),
                uid
            ),
        ));
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    Ok(())
}

/// Write via a temp file + rename so readers never see a half-written file.
pub fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = temp_path_for(path);
    fs::write(&tmp, contents)?;
    fs::rename(tmp, path)
}

/// Write a secret-bearing file atomically with mode `0600` inside a `0700` parent directory.
pub fn write_atomic_secret(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        ensure_private_dir(dir)?;
    }
    let tmp = temp_path_for(path);
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(contents)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)
}

fn temp_path_for(path: &Path) -> PathBuf {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    path.with_file_name(format!(".{name}.{}.tmp", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_secret_sets_0600_and_0700_parent() {
        let dir = tempfile::tempdir().unwrap();
        let secret_dir = dir.path().join("secrets");
        let file = secret_dir.join("subscription.url");
        write_atomic_secret(&file, b"https://example.com/sub/secret").unwrap();

        let dir_mode = fs::metadata(&secret_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "https://example.com/sub/secret"
        );
    }

    #[test]
    fn ensure_private_dir_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(ensure_private_dir(&link).is_err());
    }

    #[test]
    fn ensure_runtime_dir_enforces_0700() {
        let dir = tempfile::tempdir().unwrap();
        let rt = dir.path().join("rt");
        fs::create_dir(&rt).unwrap();
        fs::set_permissions(&rt, Permissions::from_mode(0o755)).unwrap();
        let paths = Paths {
            settings: dir.path().join("vpnx.kdl"),
            config_dir: dir.path().join("cfg"),
            data_dir: dir.path().join("data"),
            runtime_dir: rt.clone(),
        };
        paths.ensure_runtime_dir().unwrap();
        let mode = fs::metadata(&rt).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
