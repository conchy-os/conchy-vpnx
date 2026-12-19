//! User settings from `vpnx.kdl`.
//!
//! ```kdl
//! mode "auto"          // auto | tun | proxy
//! routing-mode "rule"  // rule | global | direct
//! mixed-port 7890
//! mihomo "/usr/bin/mihomo"
//! autoconnect true     // bring the VPN up when the daemon starts
//! auto-fastest true    // inject Fastest (url-test) and Failover (fallback) groups
//! community-rules false
//! community-rules-url "https://raw.githubusercontent.com/conchy-os/conchy-vpnx-rules/main/overlay.yaml"
//! dpi-enabled false
//! hwid "..."           // device id sent to the subscription server
//! subscription-update-hours 12   // default: what the server asks for, else 24; 0 = never
//! overlay "https://raw.githubusercontent.com/me/rules/main/overlay.yaml"  // repeatable
//! allow-lan false      // let other machines use the proxy (off whatever the subscription says)
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use kdl::{KdlDocument, KdlNode, KdlValue};

use crate::{Mode, RoutingMode};

pub const DEFAULT_COMMUNITY_RULES_URL: &str =
    "https://raw.githubusercontent.com/conchy-os/conchy-vpnx-rules/main/overlay.yaml";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub mode: Mode,
    pub routing_mode: RoutingMode,
    pub mixed_port: u16,
    /// Explicit mihomo binary; looked up in `PATH` when unset.
    pub mihomo: Option<PathBuf>,
    /// Bring the VPN up as soon as the daemon starts.
    pub autoconnect: bool,
    /// Inject `Fastest` (`url-test`) and `Failover` (`fallback`) auto-groups.
    pub auto_fastest: bool,
    /// Enable the built-in community rules remote overlay.
    pub community_rules_enabled: bool,
    /// URL for the community rules overlay.
    pub community_rules_url: String,
    /// Enable zapret2 (`nfqws2`) DPI bypass.
    pub dpi_enabled: bool,
    /// Device id for the subscription server; derived from machine-id when unset.
    pub hwid: Option<String>,
    /// Auto-update interval; `None` follows the server, 0 turns it off.
    pub subscription_update_hours: Option<u32>,
    /// Remote overlays, applied in order before the local `overlay.yaml`.
    pub overlays: Vec<String>,
    /// Let other machines on the network use the proxy.
    pub allow_lan: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Auto,
            routing_mode: RoutingMode::Rule,
            mixed_port: 7890,
            mihomo: None,
            autoconnect: false,
            auto_fastest: true,
            community_rules_enabled: false,
            community_rules_url: DEFAULT_COMMUNITY_RULES_URL.to_owned(),
            dpi_enabled: false,
            hwid: None,
            subscription_update_hours: None,
            overlays: Vec::new(),
            allow_lan: false,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let doc: KdlDocument = text.parse()?;
        let mut s = Self::default();
        if let Some(v) = doc.get_arg("mode").and_then(|v| v.as_string()) {
            s.mode = v.parse()?;
        }
        if let Some(v) = doc.get_arg("routing-mode").and_then(|v| v.as_string()) {
            s.routing_mode = v.parse()?;
        }
        if let Some(v) = doc.get_arg("mixed-port").and_then(|v| v.as_i64()) {
            s.mixed_port = u16::try_from(v).context("mixed-port out of range")?;
        }
        if let Some(v) = doc.get_arg("mihomo").and_then(|v| v.as_string()) {
            s.mihomo = Some(v.into());
        }
        if let Some(v) = doc.get_arg("autoconnect").and_then(|v| v.as_bool()) {
            s.autoconnect = v;
        }
        if let Some(v) = doc.get_arg("auto-fastest").and_then(|v| v.as_bool()) {
            s.auto_fastest = v;
        }
        if let Some(v) = doc.get_arg("community-rules").and_then(|v| v.as_bool()) {
            s.community_rules_enabled = v;
        }
        if let Some(v) = doc
            .get_arg("community-rules-url")
            .and_then(|v| v.as_string())
        {
            if !v.trim().is_empty() {
                s.community_rules_url = v.trim().to_owned();
            }
        }
        if let Some(v) = doc.get_arg("dpi-enabled").and_then(|v| v.as_bool()) {
            s.dpi_enabled = v;
        }
        if let Some(v) = doc.get_arg("allow-lan").and_then(|v| v.as_bool()) {
            s.allow_lan = v;
        }
        if let Some(v) = doc
            .get_arg("subscription-update-hours")
            .and_then(|v| v.as_i64())
        {
            s.subscription_update_hours =
                Some(u32::try_from(v).context("subscription-update-hours out of range")?);
        }
        s.overlays = doc
            .nodes()
            .iter()
            .filter(|n| n.name().value() == "overlay")
            .filter_map(|n| n.get(0).and_then(|v| v.value().as_string()))
            .map(str::to_owned)
            .collect();
        if let Some(v) = doc.get_arg("hwid").and_then(|v| v.as_string()) {
            s.hwid = Some(v.to_owned()).filter(|v| !v.trim().is_empty());
        }
        Ok(s)
    }

    fn save_value(path: &Path, key: &str, value: KdlValue) -> Result<()> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut doc: KdlDocument = text.parse()?;
        match doc.get_mut(key) {
            Some(node) => {
                node.entries_mut().clear();
                node.push(value);
            }
            None => {
                let mut node = KdlNode::new(key);
                node.push(value);
                doc.nodes_mut().push(node);
            }
        }
        crate::paths::write_atomic_secret(path, doc.to_string().as_bytes())?;
        Ok(())
    }

    /// Change `mode` in the file, keeping the rest of it (and its comments) intact.
    pub fn save_mode(path: &Path, mode: Mode) -> Result<()> {
        Self::save_value(path, "mode", KdlValue::String(mode.as_str().to_owned()))
    }

    /// Change `routing-mode` in the file, keeping comments intact.
    pub fn save_routing_mode(path: &Path, mode: RoutingMode) -> Result<()> {
        Self::save_value(
            path,
            "routing-mode",
            KdlValue::String(mode.as_str().to_owned()),
        )
    }

    /// Change a boolean setting in-place, keeping comments intact.
    pub fn save_bool(path: &Path, key: &str, value: bool) -> Result<()> {
        Self::save_value(path, key, KdlValue::Bool(value))
    }

    /// Change a string setting in-place, keeping comments intact.
    pub fn save_string(path: &Path, key: &str, value: &str) -> Result<()> {
        Self::save_value(path, key, KdlValue::String(value.to_owned()))
    }

    /// Add an `overlay "url"` node, keeping the rest of the file intact.
    /// Returns `false` if it was already there.
    pub fn add_overlay(path: &Path, url: &str) -> Result<bool> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut doc: KdlDocument = text.parse()?;
        if Self::parse(&text)?.overlays.iter().any(|u| u == url) {
            return Ok(false);
        }
        let mut node = KdlNode::new("overlay");
        node.push(url);
        doc.nodes_mut().push(node);
        crate::paths::write_atomic_secret(path, doc.to_string().as_bytes())?;
        Ok(true)
    }

    /// Remove `overlay "url"` nodes. Returns `false` if there was none.
    pub fn remove_overlay(path: &Path, url: &str) -> Result<bool> {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut doc: KdlDocument = text.parse()?;
        let before = doc.nodes().len();
        doc.nodes_mut().retain(|n| {
            !(n.name().value() == "overlay"
                && n.get(0).and_then(|v| v.value().as_string()) == Some(url))
        });
        if doc.nodes().len() == before {
            return Ok(false);
        }
        crate::paths::write_atomic_secret(path, doc.to_string().as_bytes())?;
        Ok(true)
    }

    /// Effective remote overlays list (community rules first when enabled, then user overlays).
    pub fn effective_overlays(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.community_rules_enabled && !self.community_rules_url.is_empty() {
            out.push(self.community_rules_url.clone());
        }
        for u in &self.overlays {
            if !out.contains(u) {
                out.push(u.clone());
            }
        }
        out
    }

    /// The mihomo binary to run.
    pub fn mihomo_bin(&self) -> Result<PathBuf> {
        let bin = if let Some(p) = &self.mihomo {
            p.clone()
        } else {
            let path = std::env::var_os("PATH").unwrap_or_default();
            std::env::split_paths(&path)
                .map(|dir| dir.join("mihomo"))
                .find(|p| p.is_file())
                .context("mihomo not found in PATH; install it or set `mihomo` in vpnx.kdl")?
        };
        // Void's /usr/sbin points to /usr/bin. The privileged TUN helper
        // requires a canonical path to the root-owned executable.
        Ok(std::fs::canonicalize(&bin).unwrap_or(bin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_defaults() {
        let s = Settings::parse(
            "mode \"tun\"\nrouting-mode \"global\"\nmixed-port 1080\nautoconnect true\nauto-fastest false\ncommunity-rules true\ndpi-enabled true",
        )
        .unwrap();
        assert_eq!(s.mode, Mode::Tun);
        assert_eq!(s.routing_mode, RoutingMode::Global);
        assert!(s.autoconnect);
        assert!(!s.auto_fastest);
        assert!(s.community_rules_enabled);
        assert!(s.dpi_enabled);
        assert_eq!(s.mixed_port, 1080);
        assert_eq!(Settings::parse("").unwrap(), Settings::default());
        assert!(Settings::parse("mode \"wat\"").is_err());
        assert!(Settings::parse("routing-mode \"wat\"").is_err());
    }

    #[test]
    fn resolves_mihomo_through_symlinked_directory() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir(&bin_dir).unwrap();
        let bin = bin_dir.join("mihomo");
        std::fs::write(&bin, "").unwrap();
        let sbin = dir.path().join("sbin");
        std::os::unix::fs::symlink(&bin_dir, &sbin).unwrap();

        let settings = Settings {
            mihomo: Some(sbin.join("mihomo")),
            ..Settings::default()
        };
        assert_eq!(settings.mihomo_bin().unwrap(), bin.canonicalize().unwrap());
    }

    #[test]
    fn overlays_are_added_and_removed_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpnx.kdl");
        std::fs::write(&path, "// mine\nmode \"tun\"\n").unwrap();
        assert!(Settings::add_overlay(&path, "https://a.example/o.yaml").unwrap());
        assert!(Settings::add_overlay(&path, "file:///b.yaml").unwrap());
        assert!(!Settings::add_overlay(&path, "file:///b.yaml").unwrap());
        let s = Settings::load(&path).unwrap();
        assert_eq!(s.overlays, ["https://a.example/o.yaml", "file:///b.yaml"]);
        assert!(Settings::remove_overlay(&path, "https://a.example/o.yaml").unwrap());
        assert!(!Settings::remove_overlay(&path, "https://a.example/o.yaml").unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("// mine") && text.contains("mode \"tun\""));
        assert_eq!(Settings::load(&path).unwrap().overlays, ["file:///b.yaml"]);
    }

    #[test]
    fn save_mode_keeps_other_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpnx.kdl");
        std::fs::write(&path, "// mine\nmixed-port 1080\nmode \"auto\"\n").unwrap();
        Settings::save_mode(&path, Mode::Proxy).unwrap();
        Settings::save_routing_mode(&path, RoutingMode::Direct).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("// mine"));
        let s = Settings::parse(&text).unwrap();
        assert_eq!(
            (s.mode, s.routing_mode, s.mixed_port),
            (Mode::Proxy, RoutingMode::Direct, 1080)
        );
    }
}
