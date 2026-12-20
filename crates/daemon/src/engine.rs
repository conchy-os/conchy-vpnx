//! The daemon's state machine: build the config, run mihomo, set the proxy,
//! manage multi-subscription profiles/pool and zapret2 DPI bypass.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value as Json};
use tokio::sync::{watch, Mutex};
use vpnx_core::api::Api;
use vpnx_core::device::Device;
use vpnx_core::dpi;
use vpnx_core::merge::{self, Forced, Layer};
use vpnx_core::mihomo::{self, Launch, ProcState, Supervisor};
use vpnx_core::overlay::{self, OverlayTokens};
use vpnx_core::paths::{write_atomic_secret, Paths};
use vpnx_core::profiles::{ActiveTarget, ProfileMeta, ProfileStore};
use vpnx_core::settings::Settings;
use vpnx_core::subscription::{self, HwidMode, Meta};
use vpnx_core::{caps, conflict, Mode, RoutingMode};

use crate::proxy_env;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Down,
    Starting,
    Up,
    Restarting,
    Error,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Down => "down",
            Self::Starting => "starting",
            Self::Up => "up",
            Self::Restarting => "restarting",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub mode: Mode,
    pub effective: Option<Mode>,
    pub routing_mode: RoutingMode,
    pub error: String,
    pub warnings: Vec<String>,
    /// mihomo may create a TUN device (root or file capabilities).
    pub can_tun: bool,
    /// The mihomo binary in use, empty when none was found.
    pub mihomo: String,
    /// JSON with the active subscription's title, traffic, expiry and update times.
    pub subscription: String,
    /// JSON list of remote overlays with redacted URLs (never raw URLs or tokens).
    pub overlays: String,
    /// JSON list of configured profiles (never raw URLs).
    pub profiles: String,
    /// JSON active target (`{"kind":"profile","id":"..."}` or `{"kind":"pool"}` or empty).
    pub active_target: String,
    pub auto_fastest: bool,
    pub community_rules: bool,
    pub dpi_enabled: bool,
    pub dpi_state: String,
    pub dpi_strategy: String,
}

pub struct Engine {
    pub portal: crate::portal::Session,
    paths: Paths,
    bus: zbus::Connection,
    status: Arc<watch::Sender<Status>>,
    proc: Arc<watch::Sender<ProcState>>,
    supervisor: Option<Supervisor>,
    /// Mode and port the running mihomo was started with.
    running: Option<(Mode, u16)>,
    /// Shared flag so the crash watcher knows when to clear system proxy env.
    proxy_active: Arc<AtomicBool>,
    /// Active mixed_port synced to Docker proxy config (0 when inactive).
    docker_proxy_port: Arc<AtomicU16>,
    /// The user's GNOME proxy settings, restored when proxy mode stops or crashes.
    saved_proxy: Arc<Mutex<Option<proxy_env::Saved>>>,
    /// Why `auto` fell back to proxy, shown with the merge warnings.
    notice: Option<String>,
    /// Multi-subscription profile store (migrated automatically from legacy files).
    profiles: ProfileStore,
    /// Why the last subscription download failed.
    sub_error: Option<String>,
    /// Unix time of the last automatic download attempt.
    last_auto_update: Option<u64>,
    /// Why the last download of a remote overlay failed, by URL.
    overlay_errors: HashMap<String, String>,
}

/// When neither the user nor the server says how often to update.
const DEFAULT_UPDATE_HOURS: u32 = 24;
/// Don't hammer a server that is down or unreachable.
const RETRY_AFTER_FAILURE_SECS: u64 = 30 * 60;

impl Engine {
    pub fn new(paths: Paths, bus: zbus::Connection) -> Result<Self> {
        let _ = paths.ensure_runtime_dir();
        let settings = Settings::load(&paths.settings)?;
        let profiles = ProfileStore::load_or_migrate(&paths)?;
        let dpi_running = dpi::status();
        let status = Status {
            state: State::Down,
            mode: settings.mode,
            effective: None,
            routing_mode: settings.routing_mode,
            error: String::new(),
            warnings: Vec::new(),
            can_tun: false,
            mihomo: String::new(),
            subscription: String::new(),
            overlays: String::new(),
            profiles: String::new(),
            active_target: String::new(),
            auto_fastest: settings.auto_fastest,
            community_rules: settings.community_rules_enabled,
            dpi_enabled: dpi_running,
            dpi_state: if dpi_running {
                "running".into()
            } else {
                "off".into()
            },
            dpi_strategy: String::new(),
        };
        let engine = Self {
            portal: Default::default(),
            paths,
            bus,
            status: Arc::new(watch::channel(status).0),
            proc: Arc::new(watch::channel(ProcState::Stopped).0),
            supervisor: None,
            running: None,
            proxy_active: Arc::new(AtomicBool::new(false)),
            docker_proxy_port: Arc::new(AtomicU16::new(0)),
            saved_proxy: Arc::new(Mutex::new(None)),
            notice: None,
            profiles,
            sub_error: None,
            last_auto_update: None,
            overlay_errors: HashMap::new(),
        };
        engine.refresh_binary(&settings);
        engine.publish_profiles();
        engine.publish_subscription();
        engine.publish_overlays();
        Ok(engine)
    }

    pub fn autoconnect(&self) -> bool {
        Settings::load(&self.paths.settings)
            .map(|s| s.autoconnect)
            .unwrap_or(false)
    }

    /// Re-check which mihomo is used and whether it may run TUN. Capabilities
    /// change behind our back (`setcap`, or lost on a package upgrade).
    fn refresh_binary(&self, settings: &Settings) {
        let bin = settings.mihomo_bin().ok();
        let can_tun = bin.as_deref().is_some_and(caps::can_tun);
        let mihomo = bin
            .map(|b| b.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.status.send_if_modified(|s| {
            let changed = s.can_tun != can_tun || s.mihomo != mihomo;
            s.can_tun = can_tun;
            s.mihomo = mihomo;
            changed
        });
    }

    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.subscribe()
    }

    /// Follow crashes and restarts of mihomo. Clears system proxy env on crash loop!
    pub fn spawn_proc_watcher(&self) {
        let mut rx = self.proc.subscribe();
        let status = self.status.clone();
        let bus = self.bus.clone();
        let proxy_active = self.proxy_active.clone();
        let docker_proxy_port = self.docker_proxy_port.clone();
        let saved_proxy = self.saved_proxy.clone();
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                let proc = rx.borrow_and_update().clone();
                if matches!(proc, ProcState::Failed(_)) {
                    if proxy_active.swap(false, Ordering::SeqCst) {
                        let saved = saved_proxy.lock().await.take();
                        proxy_env::clear(&bus, saved).await;
                    }
                    let docker_port = docker_proxy_port.swap(0, Ordering::SeqCst);
                    if docker_port != 0 {
                        proxy_env::clear_docker(Some(docker_port)).await;
                    }
                }
                status.send_if_modified(|s| {
                    let prev = s.clone();
                    match proc {
                        ProcState::Running if s.state == State::Restarting => s.state = State::Up,
                        ProcState::Restarting if s.state == State::Up => {
                            s.state = State::Restarting
                        }
                        ProcState::Failed(ref e) => {
                            s.state = State::Error;
                            s.effective = None;
                            s.error = e.clone();
                        }
                        _ => {}
                    }
                    *s != prev
                });
            }
        });
    }

    /// Called when the system resumes from suspend (`elogind` `PrepareForSleep(false)`).
    pub async fn on_resume(&mut self) {
        if !self.is_running() {
            return;
        }
        tracing::info!("system resumed from sleep; checking mihomo health");
        let api = Api::new(self.paths.controller_socket());
        match api.version().await {
            Ok(_) => {
                if let Err(e) = self.reload().await {
                    tracing::warn!("post-resume reload failed: {e:#}");
                }
            }
            Err(e) => {
                tracing::warn!("mihomo unresponsive after sleep ({e:#}), restarting");
                self.stop_process().await;
                if let Err(e) = self.fresh_start().await {
                    tracing::warn!("post-resume restart failed: {e:#}");
                }
            }
        }
    }

    pub fn is_running(&self) -> bool {
        self.supervisor.is_some()
            && matches!(
                *self.proc.borrow(),
                ProcState::Running | ProcState::Restarting
            )
    }

    pub async fn up(&mut self) -> Result<()> {
        if self.is_running() {
            return self.reload().await;
        }
        self.fresh_start().await
    }

    async fn fresh_start(&mut self) -> Result<()> {
        self.set_state(State::Starting, None);
        let result = self.start().await;
        if let Err(e) = &result {
            self.stop_process().await;
            self.status.send_modify(|s| {
                s.state = State::Error;
                s.effective = None;
                s.error = format!("{e:#}");
            });
        }
        result
    }

    async fn start(&mut self) -> Result<()> {
        if let Some(old) = self.supervisor.take() {
            old.stop().await;
        }
        self.paths.ensure_runtime_dir()?;
        let settings = Settings::load(&self.paths.settings)?;
        self.refresh_binary(&settings);
        let bin = settings.mihomo_bin()?;
        let effective = self.effective_mode(&settings, &bin).await?;
        self.build_config(&settings, &bin, effective).await?;

        let launch = Launch {
            bin,
            home: self.paths.mihomo_home(),
            config: self.paths.mihomo_config(),
            socket: self.paths.controller_socket(),
        };
        self.supervisor = Some(Supervisor::start(launch, self.proc.clone()).await?);
        self.running = Some((effective, settings.mixed_port));
        if effective == Mode::Proxy {
            let saved = proxy_env::set(&self.bus, settings.mixed_port).await;
            *self.saved_proxy.lock().await = Some(saved);
            self.proxy_active.store(true, Ordering::SeqCst);
        }
        proxy_env::set_docker(settings.mixed_port).await;
        self.docker_proxy_port
            .store(settings.mixed_port, Ordering::SeqCst);
        self.status.send_modify(|s| {
            s.state = State::Up;
            s.mode = settings.mode;
            s.routing_mode = settings.routing_mode;
            s.effective = Some(effective);
            s.error.clear();
        });
        Ok(())
    }

    pub async fn down(&mut self) -> Result<()> {
        self.stop_process().await;
        self.set_state(State::Down, None);
        Ok(())
    }

    async fn stop_process(&mut self) {
        if let Some(sup) = self.supervisor.take() {
            sup.stop().await;
        }
        let was_proxy = matches!(self.running.take(), Some((Mode::Proxy, _)))
            | self.proxy_active.swap(false, Ordering::SeqCst);
        if was_proxy {
            let saved = self.saved_proxy.lock().await.take();
            proxy_env::clear(&self.bus, saved).await;
        }
        let docker_port = self.docker_proxy_port.swap(0, Ordering::SeqCst);
        if docker_port != 0 {
            proxy_env::clear_docker(Some(docker_port)).await;
        }
    }

    /// Rebuild the config and apply it; restarts when mode or port changed.
    pub async fn reload(&mut self) -> Result<()> {
        let settings = Settings::load(&self.paths.settings)?;
        self.status.send_modify(|s| {
            s.mode = settings.mode;
            s.routing_mode = settings.routing_mode;
            s.auto_fastest = settings.auto_fastest;
            s.community_rules = settings.community_rules_enabled;
        });
        self.refresh_binary(&settings);
        let bin = settings.mihomo_bin()?;
        let effective = self.effective_mode(&settings, &bin).await?;

        if !self.is_running() {
            // Validate only, so errors show up before the user hits "up".
            return self.build_config(&settings, &bin, effective).await;
        }
        if self.running != Some((effective, settings.mixed_port)) {
            self.stop_process().await;
            return self.fresh_start().await;
        }
        self.build_config(&settings, &bin, effective).await?;
        Api::new(self.paths.controller_socket())
            .reload(&self.paths.mihomo_config())
            .await
    }

    pub async fn set_mode(&mut self, mode: Mode) -> Result<()> {
        Settings::save_mode(&self.paths.settings, mode)?;
        self.status.send_modify(|s| s.mode = mode);
        if self.is_running() {
            self.reload().await?;
        }
        Ok(())
    }

    pub async fn set_routing_mode(&mut self, mode: RoutingMode) -> Result<()> {
        Settings::save_routing_mode(&self.paths.settings, mode)?;
        self.status.send_modify(|s| s.routing_mode = mode);
        if self.is_running() {
            Api::new(self.paths.controller_socket())
                .set_routing_mode(mode)
                .await?;
        }
        Ok(())
    }

    pub async fn set_auto_fastest(&mut self, enabled: bool) -> Result<()> {
        Settings::save_bool(&self.paths.settings, "auto-fastest", enabled)?;
        self.status.send_modify(|s| s.auto_fastest = enabled);
        if self.is_running() {
            self.reload().await?;
        }
        Ok(())
    }

    pub async fn set_community_rules(&mut self, enabled: bool) -> Result<()> {
        Settings::save_bool(&self.paths.settings, "community-rules", enabled)?;
        self.status.send_modify(|s| s.community_rules = enabled);
        if enabled {
            let url = Settings::load(&self.paths.settings)
                .map(|s| s.community_rules_url)
                .unwrap_or_default();
            if !url.is_empty() {
                self.fetch_overlay(&url).await;
            }
        }
        self.publish_overlays();
        if self.is_running() {
            self.reload().await?;
        }
        Ok(())
    }

    /// Legacy single-subscription setter: updates active profile or creates `"default"`.
    pub async fn set_subscription(&mut self, url: &str) -> Result<()> {
        let url = url.trim();
        if url.is_empty() {
            bail!("empty subscription URL");
        }
        let target_id = match &self.profiles.active {
            Some(ActiveTarget::Profile(id)) => id.clone(),
            _ => {
                if self.profiles.get("default").is_none() {
                    self.profiles.profiles.push(ProfileMeta {
                        id: "default".into(),
                        name: "Default".into(),
                        hwid_mode: HwidMode::Auto,
                        hwid_detected: None,
                        ignore_provider_rules: false,
                        in_pool: true,
                        meta: Meta::default(),
                    });
                }
                self.profiles.active = Some(ActiveTarget::Profile("default".into()));
                "default".into()
            }
        };

        let hwid_mode = self
            .profiles
            .get(&target_id)
            .map(|p| p.hwid_mode)
            .unwrap_or(HwidMode::Auto);
        let outcome = self.download_for_profile(&target_id, url, hwid_mode).await;
        if let Ok(outcome) = &outcome {
            ProfileStore::save_profile_url(&self.paths, &target_id, url)?;
            write_atomic_secret(&self.paths.subscription_url(), url.as_bytes())?;
            if let Some(p) = self.profiles.get_mut(&target_id) {
                p.meta = outcome.meta.clone();
                p.hwid_detected = Some(outcome.hwid_required);
                if let Some(title) = &outcome.meta.title {
                    if p.name == "Default" {
                        p.name = title.clone();
                    }
                }
            }
            self.profiles.save(&self.paths)?;
        }
        self.publish_profiles();
        self.publish_subscription();
        outcome?;
        self.fetch_overlays().await;
        self.after_subscription_change().await
    }

    pub async fn update_subscription(&mut self) -> Result<()> {
        match self.profiles.active.clone() {
            Some(ActiveTarget::Profile(id)) => self.update_single_profile(&id).await,
            Some(ActiveTarget::Pool) => {
                let ids: Vec<String> = self
                    .profiles
                    .profiles
                    .iter()
                    .filter(|p| p.in_pool)
                    .map(|p| p.id.clone())
                    .collect();
                if ids.is_empty() {
                    bail!("no profiles enabled in pool");
                }
                let mut errors = Vec::new();
                for id in ids {
                    if let Err(e) = self.download_profile_by_id(&id).await {
                        errors.push(format!("{id}: {e:#}"));
                    }
                }
                self.profiles.save(&self.paths)?;
                self.publish_profiles();
                self.publish_subscription();
                self.fetch_overlays().await;
                let reload_res = self.after_subscription_change().await;
                if !errors.is_empty() {
                    bail!("some pool profiles failed to update: {}", errors.join("; "));
                }
                reload_res
            }
            None => {
                bail!("no subscription set; use `conchy-vpnx profile add` or `subscription set`")
            }
        }
    }

    pub async fn add_profile(
        &mut self,
        name: &str,
        url: &str,
        hwid_mode: HwidMode,
        in_pool: bool,
        ignore_provider_rules: bool,
    ) -> Result<String> {
        let url = url.trim();
        if url.is_empty() {
            bail!("empty subscription URL");
        }
        let name = name.trim();
        let display_name = if name.is_empty() {
            subscription::display_host(url).unwrap_or_else(|| "Profile".to_owned())
        } else {
            name.to_owned()
        };
        let id = self.profiles.unique_id(&display_name);
        let outcome = self.download_for_profile(&id, url, hwid_mode).await?;
        ProfileStore::save_profile_url(&self.paths, &id, url)?;

        let final_name = if name.is_empty() {
            outcome.meta.title.clone().unwrap_or(display_name)
        } else {
            display_name
        };

        self.profiles.profiles.push(ProfileMeta {
            id: id.clone(),
            name: final_name,
            hwid_mode,
            hwid_detected: Some(outcome.hwid_required),
            ignore_provider_rules,
            in_pool,
            meta: outcome.meta,
        });
        if self.profiles.active.is_none() {
            self.profiles.active = Some(ActiveTarget::Profile(id.clone()));
        }
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        if self.is_running() && matches!(self.profiles.active, Some(ActiveTarget::Pool)) && in_pool
        {
            self.reload().await?;
        }
        Ok(id)
    }

    pub async fn remove_profile(&mut self, id: &str) -> Result<()> {
        let idx = self
            .profiles
            .profiles
            .iter()
            .position(|p| p.id == id)
            .with_context(|| format!("no profile with id `{id}`"))?;
        self.profiles.profiles.remove(idx);
        let _ = std::fs::remove_dir_all(self.paths.profile_dir(id));

        if self.profiles.active == Some(ActiveTarget::Profile(id.to_owned()))
            || (self.profiles.active == Some(ActiveTarget::Pool)
                && !self.profiles.profiles.iter().any(|p| p.in_pool))
        {
            self.profiles.active = self
                .profiles
                .profiles
                .first()
                .map(|p| ActiveTarget::Profile(p.id.clone()));
        }
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        if self.is_running() {
            if self.profiles.active.is_some() {
                self.reload().await?;
            } else {
                self.down().await?;
            }
        }
        Ok(())
    }

    pub async fn use_profile(&mut self, id: &str) -> Result<()> {
        if self.profiles.get(id).is_none() {
            bail!("no profile with id `{id}`");
        }
        self.profiles.active = Some(ActiveTarget::Profile(id.to_owned()));
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        self.after_subscription_change().await
    }

    pub async fn use_pool(&mut self) -> Result<()> {
        if !self.profiles.profiles.iter().any(|p| p.in_pool) {
            bail!("no profiles are enabled in the pool");
        }
        self.profiles.active = Some(ActiveTarget::Pool);
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        self.after_subscription_change().await
    }

    pub async fn update_profile(&mut self, id: &str) -> Result<()> {
        if id.trim().is_empty() {
            return self.update_subscription().await;
        }
        self.update_single_profile(id).await
    }

    async fn update_single_profile(&mut self, id: &str) -> Result<()> {
        let res = self.download_profile_by_id(id).await;
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        res?;
        self.fetch_overlays().await;
        self.after_subscription_change().await
    }

    pub async fn set_profile_hwid_mode(&mut self, id: &str, mode: HwidMode) -> Result<()> {
        let p = self
            .profiles
            .get_mut(id)
            .with_context(|| format!("no profile with id `{id}`"))?;
        p.hwid_mode = mode;
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        Ok(())
    }

    pub async fn set_profile_in_pool(&mut self, id: &str, in_pool: bool) -> Result<()> {
        let p = self
            .profiles
            .get_mut(id)
            .with_context(|| format!("no profile with id `{id}`"))?;
        p.in_pool = in_pool;
        let was_pool = self.profiles.active == Some(ActiveTarget::Pool);
        if was_pool && !self.profiles.profiles.iter().any(|p| p.in_pool) {
            self.profiles.active = self
                .profiles
                .profiles
                .first()
                .map(|p| ActiveTarget::Profile(p.id.clone()));
        }
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        self.publish_subscription();
        if self.is_running() && was_pool {
            if self.profiles.active.is_some() {
                self.reload().await?;
            } else {
                self.down().await?;
            }
        }
        Ok(())
    }

    pub async fn set_profile_ignore_rules(&mut self, id: &str, ignore: bool) -> Result<()> {
        let p = self
            .profiles
            .get_mut(id)
            .with_context(|| format!("no profile with id `{id}`"))?;
        p.ignore_provider_rules = ignore;
        self.profiles.save(&self.paths)?;
        self.publish_profiles();
        if self.is_running() && self.profiles.active == Some(ActiveTarget::Profile(id.to_owned())) {
            self.reload().await?;
        }
        Ok(())
    }

    async fn download_profile_by_id(&mut self, id: &str) -> Result<()> {
        let hwid_mode = self
            .profiles
            .get(id)
            .with_context(|| format!("no profile with id `{id}`"))?
            .hwid_mode;
        let url = ProfileStore::profile_url(&self.paths, id)
            .with_context(|| format!("profile `{id}` has no saved URL"))?;
        let outcome = self.download_for_profile(id, &url, hwid_mode).await?;
        if let Some(p) = self.profiles.get_mut(id) {
            p.meta = outcome.meta;
            p.hwid_detected = Some(outcome.hwid_required);
        }
        Ok(())
    }

    async fn download_for_profile(
        &mut self,
        id: &str,
        url: &str,
        hwid_mode: HwidMode,
    ) -> Result<subscription::FetchOutcome> {
        let dest = self.paths.profile_yaml(id);
        let device = self.device()?;
        let result = subscription::update_with_hwid_mode(url, &dest, hwid_mode, &device).await;
        self.sub_error = result.as_ref().err().map(|e| format!("{e:#}"));
        result
    }

    /// Update the subscription when its interval is up. Called periodically.
    pub async fn auto_update_subscription(&mut self) {
        if !self.subscription_due() {
            return;
        }
        self.last_auto_update = Some(subscription::now());
        match self.update_subscription().await {
            Ok(()) => tracing::info!("subscription updated"),
            Err(e) => tracing::warn!("subscription update failed, keeping the old one: {e:#}"),
        }
    }

    fn subscription_due(&self) -> bool {
        let active_meta = match &self.profiles.active {
            Some(ActiveTarget::Profile(id)) => self.profiles.get(id).map(|p| &p.meta),
            Some(ActiveTarget::Pool) => self
                .profiles
                .profiles
                .iter()
                .filter(|p| p.in_pool)
                .map(|p| &p.meta)
                .min_by_key(|m| m.updated_at),
            None => return false,
        };
        if active_meta.is_none() {
            return false;
        }
        let now = subscription::now();
        if self
            .last_auto_update
            .is_some_and(|t| now.saturating_sub(t) < RETRY_AFTER_FAILURE_SECS)
        {
            return false;
        }
        self.next_update(active_meta)
            .is_some_and(|next| now >= next)
    }

    /// `None` when auto-update is off.
    fn next_update(&self, meta: Option<&Meta>) -> Option<u64> {
        let hours = Settings::load(&self.paths.settings)
            .ok()
            .and_then(|s| s.subscription_update_hours)
            .or_else(|| meta.and_then(|m| m.interval_hours))
            .unwrap_or(DEFAULT_UPDATE_HOURS);
        (hours > 0).then(|| meta.map_or(0, |m| m.updated_at) + u64::from(hours) * 3600)
    }

    /// Add a remote overlay (optionally with a private Bearer token); downloaded
    /// first so a bad link is refused instead of saved.
    pub async fn add_overlay(&mut self, url: &str, token: Option<&str>) -> Result<()> {
        let url = url.trim();
        if url.is_empty() {
            bail!("empty overlay URL");
        }
        let token = token.map(str::trim).filter(|t| !t.is_empty());
        overlay::fetch(
            url,
            &overlay::cache_path(&self.paths.overlay_cache(), url),
            token,
        )
        .await
        .with_context(|| format!("overlay {}", overlay::label(url)))?;
        self.overlay_errors.remove(url);
        if let Some(tok) = token {
            let mut tokens = OverlayTokens::load(&self.paths.overlay_tokens());
            tokens.set_for_url(url, tok);
            tokens.save(&self.paths.overlay_tokens())?;
        }
        if !Settings::add_overlay(&self.paths.settings, url)? {
            bail!("this overlay is already added");
        }
        self.publish_overlays();
        self.reload().await
    }

    pub async fn remove_overlay(&mut self, which: &str) -> Result<()> {
        let settings = Settings::load(&self.paths.settings)?;
        let matches_which = |u: &str| {
            u == which
                || overlay::overlay_id(u) == which
                || overlay::redact_url(u) == which
                || overlay::label(u) == which
        };

        if let Some(raw_url) = settings
            .overlays
            .iter()
            .find(|u| matches_which(u.as_str()))
            .cloned()
        {
            Settings::remove_overlay(&self.paths.settings, &raw_url)?;
            let _ =
                std::fs::remove_file(overlay::cache_path(&self.paths.overlay_cache(), &raw_url));
            let mut tokens = OverlayTokens::load(&self.paths.overlay_tokens());
            if tokens.remove_for_url(&raw_url) {
                let _ = tokens.save(&self.paths.overlay_tokens());
            }
            self.overlay_errors.remove(&raw_url);
            self.publish_overlays();
            return self.reload().await;
        }

        if settings.community_rules_enabled
            && !settings.community_rules_url.is_empty()
            && matches_which(&settings.community_rules_url)
        {
            return self.set_community_rules(false).await;
        }

        bail!("no such overlay; see `conchy-vpnx overlay list`")
    }

    /// Download every remote overlay again and apply them.
    pub async fn update_overlays(&mut self) -> Result<()> {
        self.fetch_overlays().await;
        let failed: Vec<String> = self
            .overlay_errors
            .iter()
            .map(|(url, e)| format!("{}: {e}", overlay::label(url)))
            .collect();
        self.reload().await?;
        if !failed.is_empty() {
            bail!("kept the previous copy of {}", failed.join("; "));
        }
        Ok(())
    }

    /// Refresh all cached overlays; failures keep the old copy.
    async fn fetch_overlays(&mut self) {
        let urls = Settings::load(&self.paths.settings)
            .map(|s| s.effective_overlays())
            .unwrap_or_default();
        for url in urls {
            self.fetch_overlay(&url).await;
        }
        self.publish_overlays();
    }

    async fn fetch_overlay(&mut self, url: &str) {
        let dest = overlay::cache_path(&self.paths.overlay_cache(), url);
        let tokens = OverlayTokens::load(&self.paths.overlay_tokens());
        let token = tokens.get_for_url(url);
        match overlay::fetch(url, &dest, token).await {
            Ok(()) => {
                self.overlay_errors.remove(url);
            }
            Err(e) => {
                tracing::warn!("overlay {}: {e:#}", overlay::label(url));
                self.overlay_errors.insert(url.to_owned(), format!("{e:#}"));
            }
        }
    }

    fn publish_overlays(&self) {
        let settings = Settings::load(&self.paths.settings).unwrap_or_default();
        let urls = settings.effective_overlays();
        let community_url = (settings.community_rules_enabled
            && !settings.community_rules_url.is_empty())
        .then_some(settings.community_rules_url.as_str());
        let tokens = OverlayTokens::load(&self.paths.overlay_tokens());
        let json = format_overlays_json(
            &urls,
            community_url,
            &self.paths.overlay_cache(),
            &tokens,
            &self.overlay_errors,
        );
        self.status.send_if_modified(|s| {
            let changed = s.overlays != json;
            s.overlays = json;
            changed
        });
    }

    fn publish_profiles(&self) {
        let active_id = match &self.profiles.active {
            Some(ActiveTarget::Profile(id)) => Some(id.as_str()),
            _ => None,
        };
        let list: Vec<Json> = self
            .profiles
            .profiles
            .iter()
            .map(|p| {
                let host = ProfileStore::profile_url(&self.paths, &p.id)
                    .as_deref()
                    .and_then(subscription::display_host);
                json!({
                    "id": p.id,
                    "name": p.name,
                    "host": host,
                    "hwid_mode": p.hwid_mode.as_str(),
                    "hwid_detected": p.hwid_detected,
                    "ignore_provider_rules": p.ignore_provider_rules,
                    "in_pool": p.in_pool,
                    "active": active_id == Some(p.id.as_str()),
                    "title": p.meta.title,
                    "upload": p.meta.upload,
                    "download": p.meta.download,
                    "total": p.meta.total,
                    "expire": p.meta.expire,
                    "updated_at": (p.meta.updated_at > 0).then_some(p.meta.updated_at),
                })
            })
            .collect();
        let profiles_json = Json::Array(list).to_string();
        let target_json = match &self.profiles.active {
            Some(t) => serde_json::to_string(t).unwrap_or_default(),
            None => String::new(),
        };
        self.status.send_if_modified(|s| {
            let changed = s.profiles != profiles_json || s.active_target != target_json;
            s.profiles = profiles_json;
            s.active_target = target_json;
            changed
        });
    }

    /// The user's local overlay, which may not exist yet.
    pub fn overlay_path(&self) -> String {
        self.paths.overlay().to_string_lossy().into_owned()
    }

    fn publish_subscription(&self) {
        let json = match &self.profiles.active {
            Some(ActiveTarget::Profile(id)) => {
                let p = self.profiles.get(id);
                let url = ProfileStore::profile_url(&self.paths, id);
                let meta = p.map(|p| p.meta.clone()).unwrap_or_default();
                let next = url.as_ref().and(self.next_update(Some(&meta)));
                json!({
                    "configured": p.is_some(),
                    "mode": "profile",
                    "profile_id": id,
                    "host": url.as_deref().and_then(subscription::display_host),
                    "title": meta.title.or_else(|| p.map(|x| x.name.clone())),
                    "upload": meta.upload,
                    "download": meta.download,
                    "total": meta.total,
                    "expire": meta.expire,
                    "updated_at": (meta.updated_at > 0).then_some(meta.updated_at),
                    "next_update": next,
                    "error": self.sub_error,
                })
                .to_string()
            }
            Some(ActiveTarget::Pool) => {
                let pool_count = self.profiles.profiles.iter().filter(|p| p.in_pool).count();
                let latest = self
                    .profiles
                    .profiles
                    .iter()
                    .filter(|p| p.in_pool)
                    .map(|p| p.meta.updated_at)
                    .max()
                    .unwrap_or(0);
                json!({
                    "configured": pool_count > 0,
                    "mode": "pool",
                    "host": format!("pool ({pool_count} profiles)"),
                    "title": format!("Aggregated Pool ({pool_count})"),
                    "upload": Json::Null,
                    "download": Json::Null,
                    "total": Json::Null,
                    "expire": Json::Null,
                    "updated_at": (latest > 0).then_some(latest),
                    "next_update": Json::Null,
                    "error": self.sub_error,
                })
                .to_string()
            }
            None => json!({
                "configured": false,
                "host": Json::Null,
                "title": Json::Null,
                "upload": Json::Null,
                "download": Json::Null,
                "total": Json::Null,
                "expire": Json::Null,
                "updated_at": Json::Null,
                "next_update": Json::Null,
                "error": self.sub_error,
            })
            .to_string(),
        };
        self.status.send_if_modified(|s| {
            let changed = s.subscription != json;
            s.subscription = json;
            changed
        });
    }

    fn device(&self) -> Result<Device> {
        let settings = Settings::load(&self.paths.settings)?;
        Ok(Device::detect(settings.hwid.as_deref()))
    }

    async fn after_subscription_change(&mut self) -> Result<()> {
        if self.is_running() {
            self.reload().await
        } else {
            Ok(())
        }
    }

    pub async fn groups(&self) -> Result<Json> {
        let proxies = self.api()?.proxies().await?;
        Ok(Json::Array(filter_groups(&proxies)))
    }

    pub async fn select(&self, group: &str, name: &str) -> Result<()> {
        self.api()?.select(group, name).await
    }

    /// API handle for calls that should not hold the engine lock.
    pub fn api(&self) -> Result<Api> {
        if !self.is_running() {
            bail!("VPN is down");
        }
        Ok(Api::new(self.paths.controller_socket()))
    }

    /// Enable or disable zapret2 (`nfqws2`) DPI bypass. Works standalone even when
    /// no VPN subscription is configured!
    pub async fn set_dpi_enabled(&mut self, enabled: bool) -> Result<()> {
        if !enabled {
            Settings::save_bool(&self.paths.settings, "dpi-enabled", false)?;
            let _ = dpi::stop_helper().await;
            self.status.send_modify(|s| {
                s.dpi_enabled = false;
                s.dpi_state = "off".into();
                s.dpi_strategy.clear();
            });
            return Ok(());
        }

        self.status.send_modify(|s| {
            s.dpi_state = "starting".into();
        });
        let res = async {
            let (iface, gateway) = dpi::detect_default_route().await?;
            let sig = dpi::network_signature(&iface, &gateway);
            let strategies = dpi::load_strategies(&self.paths.dpi_strategies_file());
            let cache = dpi::DpiCache::load(&self.paths.dpi_cache());
            let chosen = cache
                .get(&sig)
                .and_then(|id| strategies.iter().find(|s| s.id == id))
                .or_else(|| strategies.first())
                .cloned()
                .context("no DPI strategies available")?;
            dpi::start_helper(&self.paths, &iface, dpi::DEFAULT_QNUM, &chosen).await?;
            Ok::<_, anyhow::Error>(chosen)
        }
        .await;

        match res {
            Ok(strategy) => {
                Settings::save_bool(&self.paths.settings, "dpi-enabled", true)?;
                self.status.send_modify(|s| {
                    s.dpi_enabled = true;
                    s.dpi_state = "running".into();
                    s.dpi_strategy = strategy.id;
                });
                Ok(())
            }
            Err(e) => {
                let _ = Settings::save_bool(&self.paths.settings, "dpi-enabled", false);
                self.status.send_modify(|s| {
                    s.dpi_enabled = false;
                    s.dpi_state = "error".into();
                    s.error = format!("{e:#}");
                });
                Err(e)
            }
        }
    }

    /// Validate preconditions and enter `tuning` state before running the slow
    /// DPI probe loop outside the engine lock.
    pub fn begin_autotune_dpi(&mut self) -> Result<Paths> {
        if self.is_running() && matches!(self.running, Some((Mode::Tun, _))) {
            bail!("Stop VPN (or switch to Proxy mode) before running DPI auto-tune so probes test your ISP directly, not the VPN tunnel");
        }
        self.status.send_modify(|s| {
            s.dpi_state = "tuning".into();
        });
        Ok(self.paths.clone())
    }

    /// Apply and persist the outcome of `dpi::autotune_strategies`.
    pub fn finish_autotune_dpi(&mut self, result: Result<dpi::DpiStrategy>) -> Result<String> {
        match result {
            Ok(strategy) => {
                let _ = Settings::save_bool(&self.paths.settings, "dpi-enabled", true);
                let out = json!({
                    "id": strategy.id,
                    "name": strategy.name,
                    "description": strategy.description,
                })
                .to_string();
                self.status.send_modify(|s| {
                    s.dpi_enabled = true;
                    s.dpi_state = "running".into();
                    s.dpi_strategy = strategy.id;
                });
                Ok(out)
            }
            Err(e) => {
                let _ = Settings::save_bool(&self.paths.settings, "dpi-enabled", false);
                self.status.send_modify(|s| {
                    s.dpi_enabled = false;
                    s.dpi_state = "error".into();
                    s.dpi_strategy.clear();
                    s.error = format!("{e:#}");
                });
                Err(e)
            }
        }
    }

    /// Stop DPI helper cleanly on daemon shutdown if running.
    pub async fn shutdown_dpi(&mut self) {
        if self.status.borrow().dpi_state == "running" {
            let _ = dpi::stop_helper().await;
            self.status.send_modify(|s| {
                s.dpi_state = "off".into();
            });
        }
    }

    /// Merge, validate with `mihomo -t`, then swap the config in, keeping the
    /// previous working one (all with `0600` secret permissions).
    async fn build_config(
        &mut self,
        settings: &Settings,
        bin: &std::path::Path,
        effective: Mode,
    ) -> Result<()> {
        let (sub, ignore_provider_rules, pool_mode) = match &self.profiles.active {
            Some(ActiveTarget::Profile(id)) => {
                let profile = self
                    .profiles
                    .get(id)
                    .with_context(|| format!("active profile `{id}` not found"))?;
                let yaml_path = self.paths.profile_yaml(id);
                let sub_text = std::fs::read_to_string(&yaml_path)
                    .context("no subscription yet; use `conchy-vpnx subscription set <url>`")?;
                let sub = subscription::parse(&sub_text)?;
                (sub, profile.ignore_provider_rules, false)
            }
            Some(ActiveTarget::Pool) => {
                let sub = self.profiles.build_pool_subscription(&self.paths)?;
                (sub, false, true)
            }
            None => bail!("no subscription yet; use `conchy-vpnx subscription set <url>`"),
        };

        let mut layers = Vec::new();
        let mut notes = Vec::new();
        for url in settings.effective_overlays() {
            let cache = overlay::cache_path(&self.paths.overlay_cache(), &url);
            if !cache.exists() {
                // Added by editing vpnx.kdl: fetch it on first use.
                self.fetch_overlay(&url).await;
            }
            let label = overlay::label(&url);
            match std::fs::read_to_string(&cache)
                .map_err(anyhow::Error::from)
                .and_then(|t| overlay::parse(&t))
            {
                Ok(value) => layers.push(Layer { name: label, value }),
                Err(_) => notes.push(format!(
                    "remote overlay {label} is not available yet, skipped: {}",
                    self.overlay_errors
                        .get(&url)
                        .map_or("not downloaded", String::as_str)
                )),
            }
        }
        match std::fs::read_to_string(self.paths.overlay()) {
            Ok(t) => layers.push(Layer {
                name: "overlay.yaml".into(),
                value: serde_yaml::from_str(&t).context("overlay.yaml is not valid YAML")?,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("reading overlay.yaml"),
        }
        self.publish_overlays();
        let forced = Forced {
            controller_socket: self.paths.controller_socket(),
            mixed_port: settings.mixed_port,
            tun: effective == Mode::Tun,
            allow_lan: settings.allow_lan,
            routing_mode: settings.routing_mode,
            ignore_provider_rules,
            auto_fastest: settings.auto_fastest,
            pool_mode,
        };
        let merged = merge::merge(sub, layers, &forced)?;
        let warnings: Vec<String> = self
            .notice
            .iter()
            .cloned()
            .chain(notes)
            .chain(merged.warnings.iter().map(ToString::to_string))
            .collect();
        for w in &warnings {
            tracing::warn!("merge: {w}");
        }

        let home = self.paths.mihomo_home();
        let config = self.paths.mihomo_config();
        let candidate = home.join("config.new.yaml");
        write_atomic_secret(
            &candidate,
            serde_yaml::to_string(&merged.config)?.as_bytes(),
        )?;
        if let Err(e) = mihomo::validate(bin, &home, &candidate).await {
            let _ = std::fs::remove_file(&candidate);
            return Err(e);
        }
        if config.exists() {
            if let Ok(prev_bytes) = std::fs::read(&config) {
                let _ = write_atomic_secret(&self.paths.mihomo_config_prev(), &prev_bytes);
            }
        }
        std::fs::rename(&candidate, &config)?;
        self.status.send_modify(|s| s.warnings = warnings);
        Ok(())
    }

    fn set_state(&self, state: State, effective: Option<Mode>) {
        self.status.send_modify(|s| {
            s.state = state;
            s.effective = effective;
            if state != State::Error {
                s.error.clear();
            }
        });
    }

    /// Resolve `auto`, and refuse TUN while another VPN holds all traffic.
    async fn effective_mode(&mut self, settings: &Settings, bin: &std::path::Path) -> Result<Mode> {
        self.notice = None;
        let can_tun = caps::can_tun(bin);
        let wants_tun = match settings.mode {
            Mode::Proxy => return Ok(Mode::Proxy),
            Mode::Tun if !can_tun => bail!(
                "TUN mode needs CAP_NET_ADMIN for mihomo; run `conchy-vpnx tun enable` or: {}",
                caps::grant_hint(bin)
            ),
            Mode::Tun => true,
            Mode::Auto => can_tun,
        };
        if !wants_tun {
            tracing::info!(
                "no CAP_NET_ADMIN, using proxy mode; run `conchy-vpnx tun enable` for TUN"
            );
            return Ok(Mode::Proxy);
        }
        // Our own TUN is up: its routes would look like a foreign one.
        if matches!(self.running, Some((Mode::Tun, _))) && self.is_running() {
            return Ok(Mode::Tun);
        }
        let Some(dev) = conflict::foreign_tunnel().await else {
            return Ok(Mode::Tun);
        };
        if settings.mode == Mode::Tun {
            bail!(
                "another VPN already sends all traffic through `{dev}`; \
                 turn off its TUN mode or use proxy mode"
            );
        }
        let notice = format!(
            "another VPN already sends all traffic through `{dev}`, using proxy mode instead of TUN"
        );
        tracing::warn!("{notice}");
        self.notice = Some(notice);
        Ok(Mode::Proxy)
    }
}

/// Filter mihomo's `/proxies` response into ordered proxy groups, excluding `hidden: true`.
pub(crate) fn filter_groups(proxies: &Json) -> Vec<Json> {
    let all = &proxies["proxies"];
    // GLOBAL lists groups in config order; the map itself is unordered.
    let order: Vec<&str> = all["GLOBAL"]["all"]
        .as_array()
        .map(|a| a.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    order
        .into_iter()
        .chain(std::iter::once("GLOBAL"))
        .filter_map(|name| {
            let p = &all[name];
            if p["hidden"].as_bool() == Some(true) {
                return None;
            }
            p["all"].as_array()?;
            Some(json!({
                "name": name,
                "type": p["type"],
                "now": p["now"],
                "all": p["all"],
            }))
        })
        .collect()
}

/// Format remote overlays for D-Bus publication with redacted URLs (never raw URLs or tokens).
pub(crate) fn format_overlays_json(
    urls: &[String],
    community_url: Option<&str>,
    cache_dir: &std::path::Path,
    tokens: &OverlayTokens,
    errors: &HashMap<String, String>,
) -> String {
    let list: Vec<Json> = urls
        .iter()
        .map(|url| {
            let cache = overlay::cache_path(cache_dir, url);
            let updated_at = std::fs::metadata(&cache)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            json!({
                "id": overlay::overlay_id(url),
                "url": overlay::redact_url(url),
                "label": overlay::label(url),
                "name": overlay::file_name(url),
                "source": overlay::source(url),
                "builtin": community_url == Some(url.as_str()),
                "has_token": tokens.has_for_url(url),
                "updated_at": updated_at,
                "error": errors.get(url),
            })
        })
        .collect();
    Json::Array(list).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_groups_excludes_hidden_groups() {
        let proxies = json!({
            "proxies": {
                "GLOBAL": {
                    "type": "Selector",
                    "now": "Proxy",
                    "all": ["Proxy", "HiddenGroup", "Fastest"]
                },
                "Proxy": {
                    "type": "Selector",
                    "now": "Fastest",
                    "all": ["Fastest", "NL-1"]
                },
                "HiddenGroup": {
                    "type": "URLTest",
                    "hidden": true,
                    "now": "NL-1",
                    "all": ["NL-1"]
                },
                "Fastest": {
                    "type": "URLTest",
                    "hidden": false,
                    "now": "NL-1",
                    "all": ["NL-1"]
                }
            }
        });
        let filtered = filter_groups(&proxies);
        let names: Vec<&str> = filtered.iter().filter_map(|g| g["name"].as_str()).collect();
        assert_eq!(names, vec!["Proxy", "Fastest", "GLOBAL"]);
    }

    #[test]
    fn published_overlays_redact_urls_and_never_leak_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let secret_url =
            "https://alice:topsecret@raw.githubusercontent.com/org/private-repo/main/my.yaml?token=SUPERSECRET";
        let mut tokens = OverlayTokens::default();
        tokens.set_for_url(secret_url, "ghp_BEARER_SECRET_TOKEN");

        let community_url = vpnx_core::settings::DEFAULT_COMMUNITY_RULES_URL;
        let json_str = format_overlays_json(
            &[community_url.to_owned(), secret_url.to_owned()],
            Some(community_url),
            dir.path(),
            &tokens,
            &HashMap::new(),
        );
        assert!(!json_str.contains("SUPERSECRET"));
        assert!(!json_str.contains("topsecret"));
        assert!(!json_str.contains("private-repo"));
        assert!(!json_str.contains("ghp_BEARER_SECRET_TOKEN"));

        let parsed: Vec<Json> = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0]["builtin"], true);
        assert_eq!(parsed[1]["builtin"], false);
        assert_eq!(
            parsed[1]["url"],
            "https://raw.githubusercontent.com/…/my.yaml"
        );
        assert_eq!(parsed[1]["has_token"], true);
        assert_eq!(parsed[1]["id"], overlay::overlay_id(secret_url));
    }
}
