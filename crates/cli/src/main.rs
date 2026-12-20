use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use vpnx_client::VpnxProxy;

#[derive(Parser)]
#[command(
    name = "conchy-vpnx",
    version,
    about = "Control the conchy-vpnx daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the VPN (or apply the current config if it is running)
    Up,
    /// Stop the VPN
    Down,
    /// Pause VPNX and open the Wi-Fi login page
    WifiLogin,
    /// Show state, mode, routing, DPI and merge warnings
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Set the mode: auto, tun or proxy
    Mode { mode: String },
    /// Set mihomo's routing mode: rule, global or direct
    Routing {
        #[arg(value_parser = ["rule", "global", "direct"])]
        mode: String,
    },
    /// Re-merge subscription + overlay.yaml and apply
    Reload,
    /// Manage the subscription (legacy single-profile shortcuts)
    #[command(subcommand)]
    Subscription(Sub),
    /// Manage multi-subscription profiles
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Manage the aggregated multi-subscription pool
    #[command(subcommand)]
    Pool(PoolCmd),
    /// Remote overlays: merge configs downloaded from the network
    #[command(subcommand)]
    Overlay(OverlayCmd),
    /// zapret2 (nfqws2) DPI bypass control
    #[command(subcommand)]
    Dpi(DpiCmd),
    /// List proxy groups and the selected proxy
    Groups {
        #[arg(long)]
        json: bool,
    },
    /// Select a proxy in a group
    Select { group: String, proxy: String },
    /// Measure latency of a proxy
    Delay { proxy: String },
    /// Allow or forbid TUN mode (asks for the administrator password)
    Tun {
        #[arg(value_parser = ["enable", "disable"])]
        action: String,
    },
}

#[derive(Subcommand)]
enum Sub {
    /// Set the subscription URL and download it
    Set { url: String },
    /// Download the subscription again
    Update,
    /// Title, traffic, expiry and update times
    Show {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// List configured subscription profiles
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add a new subscription profile
    Add {
        name: String,
        url: String,
        #[arg(long, default_value = "auto", value_parser = ["auto", "always", "never"])]
        hwid: String,
        /// Exclude this profile from the aggregated Pool
        #[arg(long)]
        no_pool: bool,
        /// Strip provider rules and rule-providers before applying overlays
        #[arg(long)]
        ignore_rules: bool,
    },
    /// Activate a single profile
    Use { id: String },
    /// Remove a profile by ID
    Remove { id: String },
    /// Re-download a profile (or active target if omitted)
    Update { id: Option<String> },
    /// Set HWID mode (auto, always, never) for a profile
    Hwid {
        id: String,
        #[arg(value_parser = ["auto", "always", "never"])]
        mode: String,
    },
    /// Toggle whether a profile is included in the aggregated Pool
    PoolToggle {
        id: String,
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
    },
    /// Set whether to ignore provider rules for a profile
    IgnoreRules {
        id: String,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Subcommand)]
enum PoolCmd {
    /// Switch active target to the aggregated multi-subscription Pool
    Use,
}

#[derive(Subcommand)]
enum OverlayCmd {
    /// Remote overlays in merge order (the local overlay.yaml comes last)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Add an overlay by URL (https:// or file://); it is downloaded first
    Add {
        url: String,
        /// Optional Bearer token for private GitHub raw URLs (stored in 0600 file)
        #[arg(long)]
        token: Option<String>,
    },
    /// Remove an overlay by ID, redacted URL, or its number in `list`
    Remove { which: String },
    /// Download all overlays again and apply them
    Update,
    /// Enable or disable the built-in community rules overlay
    Community {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Subcommand)]
enum DpiCmd {
    /// Enable zapret2 (nfqws2) DPI bypass
    On,
    /// Disable zapret2 (nfqws2) DPI bypass
    Off,
    /// Show DPI bypass status and active strategy
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Auto-tune zapret2 (nfqws2) strategies for the current network
    Autotune,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Die quietly on a closed pipe (`conchy-vpnx status | head -1`) instead
    // of panicking in println!.
    // SAFETY: restoring the default disposition before any other thread uses
    // signals.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let cli = Cli::parse();
    let conn = zbus::Connection::session().await?;
    let vpnx = VpnxProxy::new(&conn).await?;
    let ping = vpnx.state().await;
    ping.context("conchy-vpnxd is not running")?;

    match cli.command {
        Command::Up => vpnx.up().await?,
        Command::Down => vpnx.down().await?,
        Command::WifiLogin => vpnx.wifi_login().await?,
        Command::Status { json } => status(&vpnx, json).await?,
        Command::Mode { mode } => vpnx.set_mode(&mode).await?,
        Command::Routing { mode } => vpnx.set_routing_mode(&mode).await?,
        Command::Reload => vpnx.reload().await?,
        Command::Subscription(Sub::Set { url }) => vpnx.set_subscription(&url).await?,
        Command::Subscription(Sub::Update) => vpnx.update_subscription().await?,
        Command::Subscription(Sub::Show { json }) => {
            let text = vpnx.subscription().await?;
            if json {
                println!("{text}");
            } else {
                for line in subscription_lines(&serde_json::from_str(&text)?) {
                    println!("{line}");
                }
            }
        }
        Command::Profile(cmd) => profile(&vpnx, cmd).await?,
        Command::Pool(PoolCmd::Use) => vpnx.use_pool().await?,
        Command::Groups { json } => groups(&vpnx, json).await?,
        Command::Select { group, proxy } => vpnx.select_proxy(&group, &proxy).await?,
        Command::Delay { proxy } => println!("{} ms", vpnx.delay(&proxy).await?),
        Command::Overlay(cmd) => overlay(&vpnx, cmd).await?,
        Command::Dpi(cmd) => dpi(&vpnx, cmd).await?,
        Command::Tun { action } => tun(&vpnx, action == "enable").await?,
    }
    Ok(())
}

async fn status(vpnx: &VpnxProxy<'_>, as_json: bool) -> Result<()> {
    let (
        state,
        mode,
        effective,
        routing,
        error,
        warnings,
        can_tun,
        mihomo,
        active_target,
        dpi_enabled,
        dpi_state,
        dpi_strategy,
    ) = (
        vpnx.state().await?,
        vpnx.mode().await?,
        vpnx.effective_mode().await?,
        vpnx.routing_mode().await?,
        vpnx.last_error().await?,
        vpnx.warnings().await?,
        vpnx.can_tun().await?,
        vpnx.mihomo_path().await?,
        vpnx.active_target().await?,
        vpnx.dpi_enabled().await?,
        vpnx.dpi_state().await?,
        vpnx.dpi_strategy().await?,
    );
    if as_json {
        let v = json!({
            "state": state,
            "mode": mode,
            "effective_mode": effective,
            "routing_mode": routing,
            "error": error,
            "warnings": warnings,
            "can_tun": can_tun,
            "mihomo": mihomo,
            "active_target": serde_json::from_str::<Value>(&active_target).unwrap_or(Value::Null),
            "dpi_enabled": dpi_enabled,
            "dpi_state": dpi_state,
            "dpi_strategy": dpi_strategy,
        });
        println!("{v}");
        return Ok(());
    }
    let running = if effective.is_empty() {
        String::new()
    } else {
        format!(" ({effective})")
    };
    println!("state:   {state}{running}");
    println!("mode:    {mode}");
    println!("routing: {routing}");
    match (mihomo.is_empty(), can_tun) {
        (true, _) => println!("tun:     mihomo not found"),
        (false, true) => println!("tun:     available"),
        (false, false) => {
            println!("tun:     not allowed, run `conchy-vpnx tun enable`")
        }
    }
    if dpi_strategy.is_empty() {
        println!("dpi:     {dpi_state}");
    } else {
        println!("dpi:     {dpi_state} ({dpi_strategy})");
    }
    let sub: Value = serde_json::from_str(&vpnx.subscription().await?).unwrap_or_default();
    if let Some(line) = subscription_lines(&sub).into_iter().next() {
        println!("sub:     {}", line.trim_start_matches("subscription: "));
    }
    if !error.is_empty() {
        println!("error:   {error}");
    }
    for w in warnings {
        println!("warning: {w}");
    }
    Ok(())
}

async fn profile(vpnx: &VpnxProxy<'_>, cmd: ProfileCmd) -> Result<()> {
    match cmd {
        ProfileCmd::List { json } => {
            let text = vpnx.profiles().await?;
            if json {
                println!("{text}");
                return Ok(());
            }
            let items: Vec<Value> = serde_json::from_str(&text)?;
            let target = vpnx.active_target().await?;
            let is_pool = serde_json::from_str::<Value>(&target)
                .ok()
                .and_then(|v| v["kind"].as_str().map(|k| k == "pool"))
                .unwrap_or(false);
            if items.is_empty() {
                println!("no profiles; add one with `conchy-vpnx profile add <name> <url>`");
                return Ok(());
            }
            if is_pool {
                println!("active target: pool");
            }
            for p in items {
                let mark = if p["active"].as_bool() == Some(true) {
                    "*"
                } else {
                    " "
                };
                let id = p["id"].as_str().unwrap_or("?");
                let name = p["name"].as_str().unwrap_or("?");
                let host = p["host"].as_str().unwrap_or("-");
                let hwid = p["hwid_mode"].as_str().unwrap_or("auto");
                let hwid_det = match p["hwid_detected"].as_bool() {
                    Some(true) => " (used)",
                    Some(false) => " (not needed)",
                    None => "",
                };
                let pool = if p["in_pool"].as_bool() == Some(true) {
                    "pool"
                } else {
                    "no-pool"
                };
                let rules = if p["ignore_provider_rules"].as_bool() == Some(true) {
                    "ignore-rules"
                } else {
                    "provider-rules"
                };
                println!("{mark} {id} ({name}) [{host}]  hwid={hwid}{hwid_det}  {pool}  {rules}");
            }
        }
        ProfileCmd::Add {
            name,
            url,
            hwid,
            no_pool,
            ignore_rules,
        } => {
            let id = vpnx
                .add_profile(&name, &url, &hwid, !no_pool, ignore_rules)
                .await?;
            println!("added profile `{id}`");
        }
        ProfileCmd::Use { id } => vpnx.use_profile(&id).await?,
        ProfileCmd::Remove { id } => vpnx.remove_profile(&id).await?,
        ProfileCmd::Update { id } => vpnx.update_profile(id.as_deref().unwrap_or("")).await?,
        ProfileCmd::Hwid { id, mode } => vpnx.set_profile_hwid_mode(&id, &mode).await?,
        ProfileCmd::PoolToggle { id, state } => {
            let in_pool = match state.as_deref() {
                Some("on") => true,
                Some("off") => false,
                _ => {
                    let items: Vec<Value> = serde_json::from_str(&vpnx.profiles().await?)?;
                    let cur = items
                        .iter()
                        .find(|p| p["id"].as_str() == Some(id.as_str()))
                        .and_then(|p| p["in_pool"].as_bool())
                        .with_context(|| format!("no profile with id `{id}`"))?;
                    !cur
                }
            };
            vpnx.set_profile_in_pool(&id, in_pool).await?;
        }
        ProfileCmd::IgnoreRules { id, state } => {
            vpnx.set_profile_ignore_rules(&id, state == "on").await?;
        }
    }
    Ok(())
}

async fn dpi(vpnx: &VpnxProxy<'_>, cmd: DpiCmd) -> Result<()> {
    match cmd {
        DpiCmd::On => {
            vpnx.set_dpi_enabled(true).await?;
            println!(
                "dpi: {} ({})",
                vpnx.dpi_state().await?,
                vpnx.dpi_strategy().await?
            );
        }
        DpiCmd::Off => {
            vpnx.set_dpi_enabled(false).await?;
            println!("dpi: off");
        }
        DpiCmd::Status { json } => {
            let (enabled, state, strategy) = (
                vpnx.dpi_enabled().await?,
                vpnx.dpi_state().await?,
                vpnx.dpi_strategy().await?,
            );
            if json {
                println!(
                    "{}",
                    json!({
                        "enabled": enabled,
                        "state": state,
                        "strategy": strategy,
                    })
                );
            } else if strategy.is_empty() {
                println!("dpi: {state}");
            } else {
                println!("dpi: {state} ({strategy})");
            }
        }
        DpiCmd::Autotune => {
            let res = vpnx.autotune_dpi().await?;
            let v: Value = serde_json::from_str(&res)?;
            println!(
                "active DPI strategy: {} ({})",
                v["name"].as_str().unwrap_or("?"),
                v["id"].as_str().unwrap_or("?")
            );
        }
    }
    Ok(())
}

async fn tun(vpnx: &VpnxProxy<'_>, enable: bool) -> Result<()> {
    let mihomo = vpnx.mihomo_path().await?;
    if mihomo.is_empty() {
        bail!("mihomo is not installed");
    }
    let cmd = vpnx_client::tun_access_command(enable, &mihomo);
    let status = tokio::process::Command::from(cmd)
        .status()
        .await
        .context("running pkexec")?;
    if !status.success() {
        bail!("pkexec failed or was cancelled ({status})");
    }
    // Re-checks the capability; without a subscription there is nothing
    // else to apply, which is fine while the VPN is down.
    if let Err(e) = vpnx.reload().await {
        if vpnx.state().await? != "down" {
            return Err(e.into());
        }
    }
    println!(
        "TUN {}",
        if vpnx.can_tun().await? {
            "available"
        } else {
            "not available"
        }
    );
    Ok(())
}

async fn overlay(vpnx: &VpnxProxy<'_>, cmd: OverlayCmd) -> Result<()> {
    let list = || async {
        let text = vpnx.overlays().await?;
        anyhow::Ok(serde_json::from_str::<Vec<Value>>(&text)?)
    };
    match cmd {
        OverlayCmd::List { json } => {
            if json {
                println!("{}", vpnx.overlays().await?);
                return Ok(());
            }
            let items = list().await?;
            if items.is_empty() {
                println!("no remote overlays; add one with `conchy-vpnx overlay add <url>`");
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or_default();
            for (i, o) in items.iter().enumerate() {
                let status = match (o["error"].as_str(), o["updated_at"].as_u64()) {
                    (Some(e), _) => format!("error: {e}"),
                    (None, Some(at)) => format!("updated {} ago", span(now.saturating_sub(at))),
                    (None, None) => "not downloaded".into(),
                };
                let auth = if o["has_token"].as_bool() == Some(true) {
                    " [auth]"
                } else {
                    ""
                };
                println!(
                    "{}. {} [{}]{auth}\n   {status}",
                    i + 1,
                    o["url"].as_str().unwrap_or("?"),
                    o["id"].as_str().unwrap_or("?"),
                );
            }
        }
        OverlayCmd::Add { url, token } => match token {
            Some(tok) => vpnx.add_overlay_with_token(&url, &tok).await?,
            None => vpnx.add_overlay(&url).await?,
        },
        OverlayCmd::Remove { which } => {
            let target = match which.parse::<usize>() {
                Ok(n) => list()
                    .await?
                    .get(n.wrapping_sub(1))
                    .and_then(|o| o["id"].as_str().map(str::to_owned))
                    .with_context(|| format!("no overlay number {n}"))?,
                Err(_) => which,
            };
            vpnx.remove_overlay(&target).await?;
        }
        OverlayCmd::Update => vpnx.update_overlays().await?,
        OverlayCmd::Community { state } => vpnx.set_community_rules(state == "on").await?,
    }
    Ok(())
}

/// Human-readable lines; the first one is a summary.
fn subscription_lines(sub: &Value) -> Vec<String> {
    if sub["configured"] != Value::Bool(true) {
        return vec!["subscription: none, use `conchy-vpnx subscription set <url>`".into()];
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let name = sub["title"]
        .as_str()
        .or(sub["host"].as_str())
        .unwrap_or("subscription");
    let mut summary = vec![name.to_owned()];
    let used = sub["upload"].as_u64().unwrap_or(0) + sub["download"].as_u64().unwrap_or(0);
    match sub["total"].as_u64().filter(|&t| t > 0) {
        Some(total) => summary.push(format!("{} of {} used", size(used), size(total))),
        None if used > 0 => summary.push(format!("{} used", size(used))),
        None => {}
    }
    if let Some(expire) = sub["expire"].as_u64().filter(|&e| e > 0) {
        summary.push(if expire <= now {
            "expired".into()
        } else {
            format!("{} left", span(expire - now))
        });
    }
    let mut lines = vec![format!("subscription: {}", summary.join(" · "))];
    if let Some(host) = sub["host"].as_str() {
        lines.push(format!("server:       {host}"));
    }
    if let Some(at) = sub["updated_at"].as_u64() {
        lines.push(format!(
            "updated:      {} ago",
            span(now.saturating_sub(at))
        ));
    }
    match sub["next_update"].as_u64() {
        Some(next) if next > now => lines.push(format!("next update:  in {}", span(next - now))),
        Some(_) => lines.push("next update:  due".into()),
        None => lines.push("next update:  off".into()),
    }
    if let Some(err) = sub["error"].as_str() {
        lines.push(format!("last error:   {err}"));
    }
    lines
}

fn size(bytes: u64) -> String {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let gb = bytes as f64 / GB;
    if gb >= 10.0 {
        format!("{gb:.0} GB")
    } else if gb >= 0.1 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", bytes as f64 / 1024.0 / 1024.0)
    }
}

fn span(secs: u64) -> String {
    match secs {
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 2 * 86400 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86400),
    }
}

async fn groups(vpnx: &VpnxProxy<'_>, as_json: bool) -> Result<()> {
    let text = vpnx.groups().await?;
    if as_json {
        println!("{text}");
        return Ok(());
    }
    let groups: Value = serde_json::from_str(&text)?;
    for g in groups.as_array().into_iter().flatten() {
        println!(
            "{} [{}] -> {}",
            g["name"].as_str().unwrap_or("?"),
            g["type"].as_str().unwrap_or("?"),
            g["now"].as_str().unwrap_or("-")
        );
        for p in g["all"].as_array().into_iter().flatten() {
            let p = p.as_str().unwrap_or("?");
            let mark = if Some(p) == g["now"].as_str() {
                "*"
            } else {
                " "
            };
            println!("  {mark} {p}");
        }
    }
    Ok(())
}
