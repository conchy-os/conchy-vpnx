//! D-Bus client for `conchy-vpnxd`. Used by the CLI, conchy-shell and any other frontend.

pub const BUS_NAME: &str = "org.conchy.Vpnx";
pub const OBJECT_PATH: &str = "/org/conchy/Vpnx";

/// `org.conchy.Vpnx` on the session bus.
///
/// `State` is one of `down`, `starting`, `up`, `restarting`, `error`.
/// `Mode` is the configured mode (`auto`, `tun`, `proxy`); `EffectiveMode` is
/// what is actually running (`tun` or `proxy`, empty while down).
/// `RoutingMode` is one of `rule`, `global`, `direct`.
#[zbus::proxy(
    interface = "org.conchy.Vpnx",
    default_service = "org.conchy.Vpnx",
    default_path = "/org/conchy/Vpnx"
)]
pub trait Vpnx {
    fn up(&self) -> zbus::Result<()>;
    fn down(&self) -> zbus::Result<()>;
    fn wifi_login(&self) -> zbus::Result<()>;
    /// Re-merge subscription + overlay and apply it.
    fn reload(&self) -> zbus::Result<()>;
    fn set_mode(&self, mode: &str) -> zbus::Result<()>;
    /// Set mihomo's routing mode (`rule`, `global`, `direct`).
    fn set_routing_mode(&self, mode: &str) -> zbus::Result<()>;
    fn set_subscription(&self, url: &str) -> zbus::Result<()>;
    fn update_subscription(&self) -> zbus::Result<()>;
    /// JSON array of groups: `[{"name", "type", "now", "all": [..]}]` (hidden groups excluded).
    fn groups(&self) -> zbus::Result<String>;
    fn select_proxy(&self, group: &str, name: &str) -> zbus::Result<()>;
    /// Latency in milliseconds.
    fn delay(&self, proxy: &str) -> zbus::Result<u32>;
    /// Add a remote overlay (merged before the local `overlay.yaml`).
    fn add_overlay(&self, url: &str) -> zbus::Result<()>;
    /// Add a private remote overlay with a bearer token (stored in `0600` file, never exposed).
    fn add_overlay_with_token(&self, url: &str, token: &str) -> zbus::Result<()>;
    /// Remove a remote overlay by ID, redacted URL, label, or raw URL.
    fn remove_overlay(&self, url_or_id: &str) -> zbus::Result<()>;
    /// Download the remote overlays again and apply them.
    fn update_overlays(&self) -> zbus::Result<()>;
    /// Toggle the built-in community rules overlay.
    fn set_community_rules(&self, enabled: bool) -> zbus::Result<()>;
    /// Toggle automatic `Fastest` (`url-test`) and `Failover` (`fallback`) proxy groups.
    fn set_auto_fastest(&self, enabled: bool) -> zbus::Result<()>;

    /// Add a named subscription profile; returns the assigned profile ID.
    fn add_profile(
        &self,
        name: &str,
        url: &str,
        hwid_mode: &str,
        in_pool: bool,
        ignore_provider_rules: bool,
    ) -> zbus::Result<String>;
    /// Remove a profile by ID.
    fn remove_profile(&self, id: &str) -> zbus::Result<()>;
    /// Switch active target to a single profile.
    fn use_profile(&self, id: &str) -> zbus::Result<()>;
    /// Switch active target to the aggregated multi-subscription Pool.
    fn use_pool(&self) -> zbus::Result<()>;
    /// Re-download a profile by ID (or active target / all pool profiles if `id` is empty).
    fn update_profile(&self, id: &str) -> zbus::Result<()>;
    /// Set HWID mode (`auto`, `always`, `never`) for a profile.
    fn set_profile_hwid_mode(&self, id: &str, mode: &str) -> zbus::Result<()>;
    /// Include or exclude a profile from the aggregated Pool.
    fn set_profile_in_pool(&self, id: &str, in_pool: bool) -> zbus::Result<()>;
    /// Ignore or keep provider `rules`/`rule-providers` for a profile.
    fn set_profile_ignore_rules(&self, id: &str, ignore: bool) -> zbus::Result<()>;

    /// Enable or disable zapret2 (`nfqws2`) DPI bypass (works standalone without VPN too).
    fn set_dpi_enabled(&self, enabled: bool) -> zbus::Result<()>;
    /// Auto-tune zapret2 (`nfqws2`) strategies for the current network; returns JSON of selected strategy.
    fn autotune_dpi(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn mode(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn effective_mode(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn routing_mode(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn last_error(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn warnings(&self) -> zbus::Result<Vec<String>>;
    /// mihomo may create a TUN device.
    #[zbus(property)]
    fn can_tun(&self) -> zbus::Result<bool>;
    /// The mihomo binary in use; empty when it is not installed.
    #[zbus(property)]
    fn mihomo_path(&self) -> zbus::Result<String>;
    /// JSON: `{"configured", "host", "title", "upload", "download", "total",
    /// "expire", "updated_at", "next_update", "error"}`.
    #[zbus(property)]
    fn subscription(&self) -> zbus::Result<String>;
    /// JSON list: `[{"id", "url", "label", "name", "source", "has_token", "updated_at", "error"}]`.
    /// `url` is redacted (no credentials, query params, or secret path segments).
    #[zbus(property)]
    fn overlays(&self) -> zbus::Result<String>;
    /// The local `overlay.yaml`, merged last; it may not exist yet.
    #[zbus(property)]
    fn overlay_path(&self) -> zbus::Result<String>;
    /// JSON array of configured profiles (never contains raw subscription URLs).
    #[zbus(property)]
    fn profiles(&self) -> zbus::Result<String>;
    /// JSON active target: `{"kind":"profile","id":"..."}` or `{"kind":"pool"}` (empty if none).
    #[zbus(property)]
    fn active_target(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn auto_fastest(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn community_rules(&self) -> zbus::Result<bool>;
    #[zbus(property)]
    fn dpi_enabled(&self) -> zbus::Result<bool>;
    /// One of `off`, `starting`, `running`, `tuning`, `error`.
    #[zbus(property)]
    fn dpi_state(&self) -> zbus::Result<String>;
    /// Active DPI strategy ID/name (empty when off).
    #[zbus(property)]
    fn dpi_strategy(&self) -> zbus::Result<String>;
}

/// Root helper installed next to the binaries (`packaging/conchy-vpnx-tun`).
pub const TUN_HELPER: &str = "conchy-vpnx-tun";

/// Root helper installed next to the binaries (`packaging/conchy-vpnx-dpi`).
pub const DPI_HELPER: &str = "conchy-vpnx-dpi";

const TUN_CAPS: &str = "cap_net_admin,cap_net_bind_service+ep";

/// `pkexec` command that grants (or revokes) TUN access for `mihomo`.
///
/// Run it from the user's session, where polkit can ask for the password,
/// not from the daemon. Afterwards call [`VpnxProxy::reload`] so the daemon
/// picks up the change.
pub fn tun_access_command(enable: bool, mihomo: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("pkexec");
    match find_trusted_helper(TUN_HELPER) {
        Some(helper) => {
            cmd.arg(helper)
                .arg(if enable { "enable" } else { "disable" })
                .arg(mihomo);
        }
        // Development build without the helper: works, but is not restored
        // after mihomo upgrades.
        None if enable => {
            cmd.args(["setcap", TUN_CAPS, mihomo]);
        }
        None => {
            cmd.args(["setcap", "-r", mihomo]);
        }
    }
    cmd
}

/// Look up a privileged helper in `/usr/bin` first (matching `org.conchy.vpnx.policy`),
/// falling back to `/usr/local/bin` only when root-owned and not group/world writable.
/// Never searches user-writable `PATH` directories.
fn find_trusted_helper(name: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for dir in ["/usr/bin", "/usr/local/bin"] {
        let candidate = std::path::Path::new(dir).join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            if meta.file_type().is_file()
                && meta.uid() == 0
                && (meta.permissions().mode() & 0o022) == 0
            {
                return Some(candidate);
            }
        }
    }
    None
}
