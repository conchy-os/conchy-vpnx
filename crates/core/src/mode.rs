use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How traffic is routed through mihomo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// TUN if mihomo has CAP_NET_ADMIN, otherwise system proxy.
    #[default]
    Auto,
    Tun,
    Proxy,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tun => "tun",
            Self::Proxy => "proxy",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Mode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "tun" => Ok(Self::Tun),
            "proxy" => Ok(Self::Proxy),
            other => anyhow::bail!("unknown mode `{other}` (expected auto, tun or proxy)"),
        }
    }
}

/// Mihomo's routing mode (`PATCH /configs {"mode": ...}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    /// Route according to rules (default).
    #[default]
    Rule,
    /// Send all traffic through the GLOBAL proxy group.
    Global,
    /// Send all traffic directly without proxying.
    Direct,
}

impl RoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

impl fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RoutingMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "rule" => Ok(Self::Rule),
            "global" => Ok(Self::Global),
            "direct" => Ok(Self::Direct),
            other => {
                anyhow::bail!("unknown routing mode `{other}` (expected rule, global or direct)")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_mode_roundtrip() {
        for (raw, expected) in [
            ("rule", RoutingMode::Rule),
            ("GLOBAL", RoutingMode::Global),
            ("Direct", RoutingMode::Direct),
        ] {
            let parsed: RoutingMode = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{}\"", expected.as_str()));
            let back: RoutingMode = serde_json::from_str(&json).unwrap();
            assert_eq!(back, expected);
        }
        assert!("bogus".parse::<RoutingMode>().is_err());
    }
}
