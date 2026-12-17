//! Multi-subscription profile management and aggregated pool building.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use crate::paths::{write_atomic, write_atomic_secret, Paths};
use crate::subscription::{self, HwidMode, Meta};

fn default_true() -> bool {
    true
}

/// Which subscription target is currently active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum ActiveTarget {
    Profile(String),
    Pool,
}

/// Metadata for a single named subscription profile.
/// The secret URL itself is stored separately in `profiles/<id>/url` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub hwid_mode: HwidMode,
    #[serde(default)]
    pub hwid_detected: Option<bool>,
    #[serde(default)]
    pub ignore_provider_rules: bool,
    #[serde(default = "default_true")]
    pub in_pool: bool,
    #[serde(default)]
    pub meta: Meta,
}

/// All configured subscription profiles and the active target.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    pub active: Option<ActiveTarget>,
    #[serde(default)]
    pub profiles: Vec<ProfileMeta>,
}

impl ProfileStore {
    /// Load `profiles.json`, or automatically migrate legacy single-subscription
    /// files (`subscription.url` + `subscription.yaml`) into a `"default"` profile.
    pub fn load_or_migrate(paths: &Paths) -> Result<Self> {
        let meta_path = paths.profiles_meta();
        if meta_path.exists() {
            let bytes = std::fs::read(&meta_path)
                .with_context(|| format!("reading {}", meta_path.display()))?;
            let store: Self = serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing {}", meta_path.display()))?;
            return Ok(store);
        }

        // Migrate legacy single subscription if present.
        let legacy_url = std::fs::read_to_string(paths.subscription_url())
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let legacy_yaml = std::fs::read(paths.subscription()).ok();

        if legacy_url.is_none() && legacy_yaml.is_none() {
            return Ok(Self::default());
        }

        let id = "default".to_owned();
        if let Some(url) = &legacy_url {
            write_atomic_secret(&paths.profile_url(&id), url.as_bytes())?;
        }
        if let Some(yaml) = &legacy_yaml {
            write_atomic_secret(&paths.profile_yaml(&id), yaml)?;
        }
        let meta = Meta::load(&paths.subscription_meta()).unwrap_or_default();
        let name = meta.title.clone().unwrap_or_else(|| "Default".to_owned());
        let store = Self {
            active: Some(ActiveTarget::Profile(id.clone())),
            profiles: vec![ProfileMeta {
                id,
                name,
                hwid_mode: HwidMode::Auto,
                hwid_detected: None,
                ignore_provider_rules: false,
                in_pool: true,
                meta,
            }],
        };
        store.save(paths)?;
        Ok(store)
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic(&paths.profiles_meta(), &bytes)
            .with_context(|| format!("saving {}", paths.profiles_meta().display()))
    }

    pub fn get(&self, id: &str) -> Option<&ProfileMeta> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut ProfileMeta> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    pub fn profile_url(paths: &Paths, id: &str) -> Option<String> {
        let s = std::fs::read_to_string(paths.profile_url(id)).ok()?;
        let s = s.trim();
        (!s.is_empty()).then(|| s.to_owned())
    }

    pub fn save_profile_url(paths: &Paths, id: &str, url: &str) -> Result<()> {
        write_atomic_secret(&paths.profile_url(id), url.trim().as_bytes())
            .with_context(|| format!("saving URL for profile `{id}`"))
    }

    /// Generate a unique filesystem-safe ID from a human-readable profile name.
    pub fn unique_id(&self, name: &str) -> String {
        let mut base: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        while base.contains("--") {
            base = base.replace("--", "-");
        }
        let base = base.trim_matches('-');
        let base = if base.is_empty() { "profile" } else { base };
        if self.get(base).is_none() {
            return base.to_owned();
        }
        for i in 2..1000 {
            let candidate = format!("{base}-{i}");
            if self.get(&candidate).is_none() {
                return candidate;
            }
        }
        format!("{base}-{}", subscription::now())
    }

    /// Combine real proxies from all profiles with `in_pool == true` into a single
    /// base subscription YAML mapping, prefixing node names with `[ProfileName] `.
    pub fn build_pool_subscription(&self, paths: &Paths) -> Result<Value> {
        let mut combined_proxies: Vec<Value> = Vec::new();
        let mut used_names = std::collections::HashSet::new();

        for profile in self.profiles.iter().filter(|p| p.in_pool) {
            let yaml_path = paths.profile_yaml(&profile.id);
            let Ok(text) = std::fs::read_to_string(&yaml_path) else {
                continue;
            };
            let Ok(parsed) = subscription::parse(&text) else {
                continue;
            };
            let Some(proxies) = parsed.get("proxies").and_then(Value::as_sequence) else {
                continue;
            };
            for proxy in proxies {
                let Some(mut map) = proxy.as_mapping().cloned() else {
                    continue;
                };
                if matches!(
                    map.get("type").and_then(Value::as_str),
                    Some("direct" | "dns" | "reject")
                ) {
                    continue;
                }
                if map.get("server").and_then(Value::as_str) == Some("0.0.0.0")
                    || matches!(map.get("port").and_then(Value::as_u64), Some(0 | 1))
                {
                    continue;
                }
                let orig_name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("node")
                    .to_owned();
                let mut prefixed = format!("[{}] {orig_name}", profile.name);
                if !used_names.insert(prefixed.clone()) {
                    let mut n = 2usize;
                    while !used_names.insert(format!("{prefixed} #{n}")) {
                        n += 1;
                    }
                    prefixed = format!("{prefixed} #{n}");
                }
                map.insert("name".into(), Value::String(prefixed));
                combined_proxies.push(Value::Mapping(map));
            }
        }

        if combined_proxies.is_empty() {
            bail!("no usable proxies found in any pool-enabled profile");
        }

        let mut root = Mapping::new();
        root.insert("proxies".into(), Value::Sequence(combined_proxies));
        root.insert("proxy-groups".into(), Value::Sequence(Vec::new()));
        root.insert(
            "rules".into(),
            Value::Sequence(vec![Value::String("MATCH,Proxy".into())]),
        );
        Ok(Value::Mapping(root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_paths(dir: &std::path::Path) -> Paths {
        Paths {
            settings: dir.join("vpnx.kdl"),
            config_dir: dir.join("cfg"),
            data_dir: dir.join("data"),
            runtime_dir: dir.join("rt"),
        }
    }

    #[test]
    fn migrates_legacy_subscription() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        write_atomic(
            &paths.subscription_url(),
            b"https://sub.example.com/token123",
        )
        .unwrap();
        write_atomic(
            &paths.subscription(),
            b"proxies:\n  - {name: de, type: vless, server: 1.2.3.4, port: 443}\n",
        )
        .unwrap();

        let store = ProfileStore::load_or_migrate(&paths).unwrap();
        assert_eq!(store.active, Some(ActiveTarget::Profile("default".into())));
        assert_eq!(store.profiles.len(), 1);
        assert_eq!(
            ProfileStore::profile_url(&paths, "default").as_deref(),
            Some("https://sub.example.com/token123")
        );
        let url_mode = std::fs::metadata(paths.profile_url("default"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(url_mode, 0o600);
    }

    #[test]
    fn pool_combines_and_prefixes_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let store = ProfileStore {
            active: Some(ActiveTarget::Pool),
            profiles: vec![
                ProfileMeta {
                    id: "p1".into(),
                    name: "Alpha".into(),
                    hwid_mode: HwidMode::Auto,
                    hwid_detected: None,
                    ignore_provider_rules: false,
                    in_pool: true,
                    meta: Meta::default(),
                },
                ProfileMeta {
                    id: "p2".into(),
                    name: "Beta".into(),
                    hwid_mode: HwidMode::Auto,
                    hwid_detected: None,
                    ignore_provider_rules: false,
                    in_pool: true,
                    meta: Meta::default(),
                },
                ProfileMeta {
                    id: "p3".into(),
                    name: "Excluded".into(),
                    hwid_mode: HwidMode::Auto,
                    hwid_detected: None,
                    ignore_provider_rules: false,
                    in_pool: false,
                    meta: Meta::default(),
                },
            ],
        };
        write_atomic_secret(
            &paths.profile_yaml("p1"),
            b"proxies:\n  - {name: NL, type: vless, server: 1.1.1.1, port: 443}\n",
        )
        .unwrap();
        write_atomic_secret(
            &paths.profile_yaml("p2"),
            b"proxies:\n  - {name: NL, type: vless, server: 2.2.2.2, port: 443}\n  - {name: stub, type: vless, server: 0.0.0.0, port: 1}\n",
        )
        .unwrap();
        write_atomic_secret(
            &paths.profile_yaml("p3"),
            b"proxies:\n  - {name: US, type: vless, server: 3.3.3.3, port: 443}\n",
        )
        .unwrap();

        let pool = store.build_pool_subscription(&paths).unwrap();
        let names: Vec<&str> = pool["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(names, vec!["[Alpha] NL", "[Beta] NL"]);
    }
}
