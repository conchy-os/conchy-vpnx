//! zapret2 (`nfqws2`) DPI bypass strategies, per-network caching and fast auto-tuner.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::paths::{write_atomic, write_atomic_secret, Paths};

/// Default NFQUEUE number used by `conchy-vpnx-dpi`.
pub const DEFAULT_QNUM: u16 = 200;

/// Root helper script name (`packaging/conchy-vpnx-dpi`).
pub const DPI_HELPER: &str = "conchy-vpnx-dpi";

/// Control domains tested by the auto-tuner.
const CONTROL_URLS: &[&str] = &[
    "https://www.youtube.com/generate_204",
    "https://discord.com/api/v10/gateway",
];

const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiStrategy {
    pub id: String,
    pub name: String,
    pub description: String,
    pub args: Vec<String>,
}

/// Curated list of 10 top `zapret2` (`nfqws2`) Lua DPI bypass strategies.
pub fn builtin_strategies() -> Vec<DpiStrategy> {
    vec![
        DpiStrategy {
            id: "default-md5-disorder".into(),
            name: "Default MD5 Fake + Multidisorder".into(),
            description: "Balanced zapret2 default: TCP MD5 fake TLS ClientHello + multidisorder at pos 1 & midsld, plus QUIC fake".into(),
            args: vec![
                "--filter-tcp=80".into(),
                "--filter-l7=http".into(),
                "--payload=http_req".into(),
                "--lua-desync=fake:blob=fake_default_http:tcp_md5".into(),
                "--lua-desync=multisplit:pos=method+2".into(),
                "--new".into(),
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000".into(),
                "--lua-desync=multidisorder:pos=1,midsld".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "multisplit-sni-basic".into(),
            name: "Clean TLS Multisplit (SNI + MidSLD)".into(),
            description: "Pure TCP segmentation of TLS ClientHello inside SNI without fake packets".into(),
            args: vec![
                "--filter-tcp=80".into(),
                "--filter-l7=http".into(),
                "--payload=http_req".into(),
                "--lua-desync=multisplit:pos=method+2".into(),
                "--new".into(),
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=multisplit:pos=1,sniext+1,midsld".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "multisplit-seqovl".into(),
            name: "TLS Multisplit + Sequence Overlap".into(),
            description: "Splits TLS ClientHello at SNI with TCP sequence overlap (seqovl)".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=multisplit:pos=2,midsld:seqovl=2:seqovl_pattern=0x1603030000".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "multidisorder-sni".into(),
            name: "TLS Multidisorder (Reverse Segments)".into(),
            description: "Sends TLS ClientHello segments in reverse order around SNI without fake packets".into(),
            args: vec![
                "--filter-tcp=80".into(),
                "--filter-l7=http".into(),
                "--payload=http_req".into(),
                "--lua-desync=multidisorder:pos=method+2".into(),
                "--new".into(),
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=multidisorder:pos=1,sniext+1,midsld".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "fakedsplit-autottl".into(),
            name: "Fakedsplit with Auto-TTL".into(),
            description: "Wraps split TLS segments in fake packets with automatic hop-distance TTL".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:blob=fake_default_tls".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "fakeddisorder-badsum".into(),
            name: "Fakeddisorder + Bad Checksum".into(),
            description: "Reverse-order split interleaved with bad-checksum fake TLS ClientHello packets".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fakeddisorder:pos=1,midsld:badsum:blob=fake_default_tls".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "fake-badseq-multisplit".into(),
            name: "BadSeq Fake + Multisplit".into(),
            description: "Injects a fake TLS ClientHello with out-of-window TCP sequence offset + SNI multisplit".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fake:blob=fake_default_tls:tcp_seq=-10000:repeats=2".into(),
                "--lua-desync=multisplit:pos=1,midsld".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "fake-ttl-google-tls".into(),
            name: "Low-TTL Fake + Multidisorder".into(),
            description: "Sends a fake TLS ClientHello with low TTL (ttl=5) before reverse-ordered segments".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fake:blob=fake_default_tls:ip_ttl=5:repeats=4".into(),
                "--lua-desync=multidisorder:pos=1,sniext+1".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=8".into(),
            ],
        },
        DpiStrategy {
            id: "fake-ts-fakedsplit".into(),
            name: "Bad-Timestamp Fake + Fakedsplit".into(),
            description: "Uses an invalid TCP timestamp option on fake packets combined with fakedsplit at SNI".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fakedsplit:pos=midsld:tcp_ts=-600000:blob=fake_default_tls".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=6".into(),
            ],
        },
        DpiStrategy {
            id: "multidisorder-seqovl-md5".into(),
            name: "MD5 Fake + Multidisorder Seqovl".into(),
            description: "Combines TCP MD5 fake packets with reverse-order sequence-overlapping TLS segments".into(),
            args: vec![
                "--filter-tcp=443".into(),
                "--filter-l7=tls".into(),
                "--payload=tls_client_hello".into(),
                "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=3".into(),
                "--lua-desync=multidisorder:pos=1,midsld:seqovl=2".into(),
                "--new".into(),
                "--filter-udp=443".into(),
                "--filter-l7=quic".into(),
                "--payload=quic_initial".into(),
                "--lua-desync=fake:blob=fake_default_quic:repeats=8".into(),
            ],
        },
    ]
}

/// Load strategies from `zapret-strategies.toml` if present and non-empty,
/// otherwise fall back to [`builtin_strategies`].
pub fn load_strategies(path: &Path) -> Vec<DpiStrategy> {
    if let Ok(text) = std::fs::read_to_string(path) {
        let parsed = parse_strategies_toml(&text);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    builtin_strategies()
}

/// Parser for `zapret-strategies.toml` (`[[strategy]]` sections).
/// Supports single-line and multi-line `args = [ ... ]` arrays and quoted strings
/// containing commas, colons, `=`, and inline comments outside quotes.
pub fn parse_strategies_toml(text: &str) -> Vec<DpiStrategy> {
    let mut strategies = Vec::new();
    let mut current: Option<DpiStrategy> = None;
    let mut in_args_array = false;
    let mut args_buf = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if in_args_array {
            args_buf.push('\n');
            args_buf.push_str(raw_line);
            if has_unquoted_bracket_close(line) {
                if let Some(ref mut cur) = current {
                    cur.args = parse_string_array(&args_buf);
                }
                args_buf.clear();
                in_args_array = false;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[strategy]]" {
            if let Some(s) = current.take() {
                if !s.id.is_empty() && !s.args.is_empty() {
                    strategies.push(s);
                }
            }
            current = Some(DpiStrategy {
                id: String::new(),
                name: String::new(),
                description: String::new(),
                args: Vec::new(),
            });
            continue;
        }
        let Some(ref mut cur) = current else {
            continue;
        };
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "id" => cur.id = parse_toml_string(val),
            "name" => cur.name = parse_toml_string(val),
            "description" => cur.description = parse_toml_string(val),
            "args" => {
                if has_unquoted_bracket_close(val) {
                    cur.args = parse_string_array(val);
                } else {
                    args_buf.clear();
                    args_buf.push_str(val);
                    in_args_array = true;
                }
            }
            _ => {}
        }
    }
    if in_args_array {
        if let Some(ref mut cur) = current {
            cur.args = parse_string_array(&args_buf);
        }
    }
    if let Some(mut s) = current.take() {
        if s.name.is_empty() {
            s.name = s.id.clone();
        }
        if !s.id.is_empty() && !s.args.is_empty() {
            strategies.push(s);
        }
    }
    for s in &mut strategies {
        if s.name.is_empty() {
            s.name = s.id.clone();
        }
    }
    strategies
}

fn has_unquoted_bracket_close(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in s.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '#' => break,
                '"' | '\'' => quote = Some(ch),
                ']' => return true,
                _ => {}
            }
        }
    }
    false
}

fn parse_toml_string(raw: &str) -> String {
    let s = raw.trim();
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    if first == '"' || first == '\'' {
        let mut out = String::new();
        let mut escaped = false;
        for ch in chars {
            if escaped {
                match ch {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
                escaped = false;
            } else if ch == '\\' && first == '"' {
                escaped = true;
            } else if ch == first {
                break;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        s.split('#').next().unwrap_or("").trim().to_owned()
    }
}

fn parse_string_array(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    let mut in_comment = false;
    while let Some(ch) = chars.next() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        match ch {
            '#' => in_comment = true,
            '"' | '\'' => {
                let quote = ch;
                let mut item = String::new();
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        match c {
                            'n' => item.push('\n'),
                            't' => item.push('\t'),
                            'r' => item.push('\r'),
                            '"' => item.push('"'),
                            '\\' => item.push('\\'),
                            other => item.push(other),
                        }
                        escaped = false;
                    } else if c == '\\' && quote == '"' {
                        escaped = true;
                    } else if c == quote {
                        break;
                    } else {
                        item.push(c);
                    }
                }
                if !item.is_empty() {
                    out.push(item);
                }
            }
            ']' => break,
            _ => {}
        }
    }
    out
}

/// Per-network working strategy cache (`dpi-cache.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DpiCache {
    /// Maps network signature (`"<iface>:<gateway>"`) -> working strategy ID.
    pub networks: HashMap<String, String>,
}

impl DpiCache {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic(path, &bytes).with_context(|| format!("saving {}", path.display()))
    }

    pub fn get(&self, signature: &str) -> Option<&str> {
        self.networks.get(signature).map(String::as_str)
    }

    pub fn set(&mut self, signature: impl Into<String>, strategy_id: impl Into<String>) {
        self.networks.insert(signature.into(), strategy_id.into());
    }
}

/// Active default route `(interface, gateway_ip)` detected via `ip -4 -j route show default`.
pub async fn detect_default_route() -> Result<(String, String)> {
    let out = Command::new("ip")
        .args(["-4", "-j", "route", "show", "default"])
        .output()
        .await
        .context("running `ip -4 -j route show default`")?;
    if !out.status.success() {
        bail!("`ip route show default` failed ({})", out.status);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_default_route_json(&text).context("no default IPv4 route found; check network connection")
}

/// Parse `ip -4 -j route show default` JSON into `(iface, gateway)`.
pub fn parse_default_route_json(routes_json: &str) -> Option<(String, String)> {
    let routes: Value = serde_json::from_str(routes_json).ok()?;
    let arr = routes.as_array()?;
    for r in arr {
        let dev = r["dev"].as_str()?;
        // Skip TUN interfaces so we attach DPI bypass to the physical uplink.
        if Path::new("/sys/class/net")
            .join(dev)
            .join("tun_flags")
            .exists()
        {
            continue;
        }
        let gw = r["gateway"].as_str().unwrap_or("direct");
        return Some((dev.to_owned(), gw.to_owned()));
    }
    None
}

pub fn network_signature(iface: &str, gateway: &str) -> String {
    format!("{iface}:{gateway}")
}

/// Write strategy args one per line to `path` for `conchy-vpnx-dpi start` (`0600` in `0700` dir).
pub fn write_strategy_args_file(path: &Path, strategy: &DpiStrategy) -> Result<()> {
    let content = strategy.args.join("\n") + "\n";
    write_atomic_secret(path, content.as_bytes())
        .with_context(|| format!("writing strategy args to {}", path.display()))
}

fn is_trusted_helper(path: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_file() && meta.uid() == 0 && (meta.permissions().mode() & 0o022) == 0
}

/// Locate `conchy-vpnx-dpi`: checks `/usr/bin` first (matching `org.conchy.vpnx.policy`),
/// falling back to `/usr/local/bin` only if root-owned and not group/world writable.
/// Never searches user-writable `PATH` entries.
fn find_helper() -> PathBuf {
    for dir in ["/usr/bin", "/usr/local/bin"] {
        let candidate = Path::new(dir).join(DPI_HELPER);
        if is_trusted_helper(&candidate) {
            return candidate;
        }
    }
    PathBuf::from("/usr/bin").join(DPI_HELPER)
}

/// Check whether `nfqws2` managed by `conchy-vpnx-dpi` is currently running
/// without requiring root privileges (reads `/run/conchy-vpnx-dpi.pid` and `/proc/<pid>/comm`).
pub fn status() -> bool {
    let Ok(pid_str) = std::fs::read_to_string("/run/conchy-vpnx-dpi.pid") else {
        return false;
    };
    let pid = pid_str.trim();
    if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
        return false;
    };
    comm.trim() == "nfqws2"
}

/// Start `conchy-vpnx-dpi` via `pkexec` with the given strategy on `iface`.
pub async fn start_helper(
    paths: &Paths,
    iface: &str,
    qnum: u16,
    strategy: &DpiStrategy,
) -> Result<()> {
    let args_file = paths.dpi_args_file();
    write_strategy_args_file(&args_file, strategy)?;
    let helper = find_helper();
    let out = Command::new("pkexec")
        .arg(&helper)
        .arg("start")
        .arg(iface)
        .arg(qnum.to_string())
        .arg(&args_file)
        .output()
        .await
        .with_context(|| format!("running pkexec {}", helper.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "conchy-vpnx-dpi start failed ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Stop `conchy-vpnx-dpi` via `pkexec`.
pub async fn stop_helper() -> Result<()> {
    let helper = find_helper();
    let out = Command::new("pkexec")
        .arg(&helper)
        .arg("stop")
        .output()
        .await
        .with_context(|| format!("running pkexec {}", helper.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "conchy-vpnx-dpi stop failed ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Probe control domains with a short timeout to verify DPI bypass works.
pub async fn probe_control_domains(timeout: Duration) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .build()
    else {
        return false;
    };
    for &url in CONTROL_URLS {
        match client.head(url).send().await {
            Ok(resp) if resp.status().as_u16() < 500 => {}
            _ => return false,
        }
    }
    true
}

/// Test candidate strategies (starting with the cached strategy for the current
/// network, if any) against control domains and cache the first working one.
pub async fn autotune_strategies(paths: &Paths, qnum: u16) -> Result<DpiStrategy> {
    let (iface, gateway) = detect_default_route().await?;
    let sig = network_signature(&iface, &gateway);
    let strategies = load_strategies(&paths.dpi_strategies_file());
    let mut cache = DpiCache::load(&paths.dpi_cache());

    // Try cached strategy first if present.
    let mut ordered: Vec<DpiStrategy> = Vec::with_capacity(strategies.len());
    if let Some(cached_id) = cache.get(&sig) {
        if let Some(found) = strategies.iter().find(|s| s.id == cached_id) {
            ordered.push(found.clone());
        }
    }
    for s in strategies {
        if !ordered.iter().any(|o| o.id == s.id) {
            ordered.push(s);
        }
    }

    for strategy in ordered {
        if let Err(e) = start_helper(paths, &iface, qnum, &strategy).await {
            tracing::warn!("DPI strategy `{}` failed to start: {e:#}", strategy.id);
            continue;
        }
        // Small settle time for nftables + nfqws2.
        tokio::time::sleep(Duration::from_millis(150)).await;
        if probe_control_domains(PROBE_TIMEOUT).await {
            cache.set(sig, &strategy.id);
            let _ = cache.save(&paths.dpi_cache());
            return Ok(strategy);
        }
    }

    let _ = stop_helper().await;
    bail!("no working DPI strategy found for network {sig}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_allowed_dpi_arg(arg: &str) -> bool {
        if arg == "--new" {
            return true;
        }
        let patterns = [
            r"^--filter-tcp=[0-9,-]+$",
            r"^--filter-udp=[0-9,-]+$",
            r"^--filter-l7=[a-z0-9,_-]+$",
            r"^--payload=[a-z0-9,_-]+$",
            r"^--lua-desync=[a-zA-Z0-9_:,=.+-]+$",
        ];
        patterns
            .iter()
            .any(|p| regex::Regex::new(p).unwrap().is_match(arg))
    }

    #[test]
    fn builtin_strategies_has_10_valid_entries() {
        let list = builtin_strategies();
        assert_eq!(list.len(), 10);
        let mut ids = std::collections::HashSet::new();
        for s in &list {
            assert!(!s.id.is_empty());
            assert!(!s.name.is_empty());
            assert!(!s.args.is_empty());
            assert!(ids.insert(s.id.clone()), "duplicate id {}", s.id);
            for arg in &s.args {
                assert!(
                    is_allowed_dpi_arg(arg),
                    "builtin arg must match conchy-vpnx-dpi allowlist: {arg}"
                );
            }
        }
    }

    #[test]
    fn parses_custom_strategies_toml() {
        let toml = r#"
# Custom zapret strategies
[[strategy]]
id = "custom-1"
name = "Custom Split"
description = "My custom strategy"
args = ["--filter-tcp=443", "--lua-desync=multisplit:pos=1,midsld"]

[[strategy]]
id = "custom-2"
args = ["--filter-udp=443", "--lua-desync=fake:blob=fake_default_quic:repeats=6"]
"#;
        let parsed = parse_strategies_toml(toml);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "custom-1");
        assert_eq!(parsed[0].name, "Custom Split");
        assert_eq!(
            parsed[0].args,
            vec!["--filter-tcp=443", "--lua-desync=multisplit:pos=1,midsld"]
        );
        assert_eq!(parsed[1].id, "custom-2");
        assert_eq!(parsed[1].name, "custom-2");
    }

    #[test]
    fn parses_multiline_zapret2_strategies_toml_with_commas_in_quotes() {
        let toml = r#"
schema_version = 1

[[strategy]]
id = "default-md5-disorder"
name = "Default MD5 Fake + Multidisorder"
description = "Balanced upstream zapret2 default, with commas."
isp_notes = "Rostelecom, MTS, Beeline"
args = [
  "--filter-tcp=80", "--filter-l7=http", "--payload=http_req",
  "--lua-desync=fake:blob=fake_default_http:tcp_md5",
  "--lua-desync=multisplit:pos=method+2",
  "--new",
  "--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello",
  "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000",
  "--lua-desync=multidisorder:pos=1,midsld",
  "--new",
  "--filter-udp=443", "--filter-l7=quic", "--payload=quic_initial",
  "--lua-desync=fake:blob=fake_default_quic:repeats=6",
]

[[strategy]]
id = "fakedsplit-autottl"
name = "Fakedsplit with Auto-TTL"
description = "Auto-TTL fake split"
args = [
  "--filter-tcp=443", "--filter-l7=tls", "--payload=tls_client_hello",
  "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:blob=fake_default_tls",
]
"#;
        let parsed = parse_strategies_toml(toml);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "default-md5-disorder");
        assert_eq!(parsed[0].args.len(), 16);
        assert!(parsed[0]
            .args
            .contains(&"--lua-desync=multidisorder:pos=1,midsld".to_owned()));
        assert_eq!(parsed[1].id, "fakedsplit-autottl");
        assert_eq!(
            parsed[1].args,
            vec![
                "--filter-tcp=443",
                "--filter-l7=tls",
                "--payload=tls_client_hello",
                "--lua-desync=fakedsplit:pos=midsld:ip_autottl=-2,3-20:blob=fake_default_tls",
            ]
        );
        for s in &parsed {
            for arg in &s.args {
                assert!(is_allowed_dpi_arg(arg), "unexpected arg: {arg}");
            }
        }
    }

    #[test]
    fn parses_default_route_json() {
        let json = r#"[
            {"dst":"default","gateway":"192.168.1.1","dev":"enp37s0","protocol":"dhcp","metric":100}
        ]"#;
        assert_eq!(
            parse_default_route_json(json),
            Some(("enp37s0".into(), "192.168.1.1".into()))
        );
        assert_eq!(parse_default_route_json("[]"), None);
    }

    #[test]
    fn dpi_cache_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dpi-cache.json");
        let mut cache = DpiCache::default();
        cache.set("wlan0:192.168.0.1", "multisplit-tls");
        cache.save(&path).unwrap();

        let loaded = DpiCache::load(&path);
        assert_eq!(loaded.get("wlan0:192.168.0.1"), Some("multisplit-tls"));
        assert_eq!(loaded.get("eth0:10.0.0.1"), None);
    }
}
