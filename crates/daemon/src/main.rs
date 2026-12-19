mod engine;
mod proxy_env;

use std::sync::Arc;

use anyhow::Result;
use engine::{Engine, Status};
use futures_util::StreamExt;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{watch, Mutex};
use tracing_subscriber::EnvFilter;
use vpnx_core::paths::Paths;
use vpnx_core::subscription::HwidMode;
use vpnx_core::{Mode, RoutingMode};
use zbus::{connection, fdo, interface};

const DELAY_URL: &str = "https://www.gstatic.com/generate_204";

struct Vpnx {
    engine: Arc<Mutex<Engine>>,
    status: watch::Receiver<Status>,
    /// Fixed for the daemon's lifetime; read without the engine lock.
    overlay_path: String,
}

fn failed(e: anyhow::Error) -> fdo::Error {
    fdo::Error::Failed(format!("{e:#}"))
}

#[interface(name = "org.conchy.Vpnx")]
impl Vpnx {
    async fn up(&self) -> fdo::Result<()> {
        self.engine.lock().await.up().await.map_err(failed)
    }

    async fn down(&self) -> fdo::Result<()> {
        self.engine.lock().await.down().await.map_err(failed)
    }

    async fn reload(&self) -> fdo::Result<()> {
        self.engine.lock().await.reload().await.map_err(failed)
    }

    async fn set_mode(&self, mode: &str) -> fdo::Result<()> {
        let mode: Mode = mode.parse().map_err(failed)?;
        self.engine
            .lock()
            .await
            .set_mode(mode)
            .await
            .map_err(failed)
    }

    async fn set_routing_mode(&self, mode: &str) -> fdo::Result<()> {
        let mode: RoutingMode = mode.parse().map_err(failed)?;
        self.engine
            .lock()
            .await
            .set_routing_mode(mode)
            .await
            .map_err(failed)
    }

    async fn set_subscription(&self, url: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_subscription(url)
            .await
            .map_err(failed)
    }

    async fn update_subscription(&self) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .update_subscription()
            .await
            .map_err(failed)
    }

    async fn add_overlay(&self, url: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .add_overlay(url, None)
            .await
            .map_err(failed)
    }

    async fn add_overlay_with_token(&self, url: &str, token: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .add_overlay(url, Some(token))
            .await
            .map_err(failed)
    }

    async fn remove_overlay(&self, url_or_id: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .remove_overlay(url_or_id)
            .await
            .map_err(failed)
    }

    async fn update_overlays(&self) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .update_overlays()
            .await
            .map_err(failed)
    }

    async fn set_community_rules(&self, enabled: bool) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_community_rules(enabled)
            .await
            .map_err(failed)
    }

    async fn set_auto_fastest(&self, enabled: bool) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_auto_fastest(enabled)
            .await
            .map_err(failed)
    }

    async fn add_profile(
        &self,
        name: &str,
        url: &str,
        hwid_mode: &str,
        in_pool: bool,
        ignore_provider_rules: bool,
    ) -> fdo::Result<String> {
        let hwid_mode: HwidMode = if hwid_mode.trim().is_empty() {
            HwidMode::Auto
        } else {
            hwid_mode.parse().map_err(failed)?
        };
        self.engine
            .lock()
            .await
            .add_profile(name, url, hwid_mode, in_pool, ignore_provider_rules)
            .await
            .map_err(failed)
    }

    async fn remove_profile(&self, id: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .remove_profile(id)
            .await
            .map_err(failed)
    }

    async fn use_profile(&self, id: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .use_profile(id)
            .await
            .map_err(failed)
    }

    async fn use_pool(&self) -> fdo::Result<()> {
        self.engine.lock().await.use_pool().await.map_err(failed)
    }

    async fn update_profile(&self, id: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .update_profile(id)
            .await
            .map_err(failed)
    }

    async fn set_profile_hwid_mode(&self, id: &str, mode: &str) -> fdo::Result<()> {
        let mode: HwidMode = mode.parse().map_err(failed)?;
        self.engine
            .lock()
            .await
            .set_profile_hwid_mode(id, mode)
            .await
            .map_err(failed)
    }

    async fn set_profile_in_pool(&self, id: &str, in_pool: bool) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_profile_in_pool(id, in_pool)
            .await
            .map_err(failed)
    }

    async fn set_profile_ignore_rules(&self, id: &str, ignore: bool) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_profile_ignore_rules(id, ignore)
            .await
            .map_err(failed)
    }

    async fn set_dpi_enabled(&self, enabled: bool) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .set_dpi_enabled(enabled)
            .await
            .map_err(failed)
    }

    async fn autotune_dpi(&self) -> fdo::Result<String> {
        // Don't hold the engine lock across the slow network probe loop.
        let paths = self
            .engine
            .lock()
            .await
            .begin_autotune_dpi()
            .map_err(failed)?;
        let result =
            vpnx_core::dpi::autotune_strategies(&paths, vpnx_core::dpi::DEFAULT_QNUM).await;
        self.engine
            .lock()
            .await
            .finish_autotune_dpi(result)
            .map_err(failed)
    }

    async fn groups(&self) -> fdo::Result<String> {
        let groups = self.engine.lock().await.groups().await.map_err(failed)?;
        Ok(groups.to_string())
    }

    async fn select_proxy(&self, group: &str, name: &str) -> fdo::Result<()> {
        self.engine
            .lock()
            .await
            .select(group, name)
            .await
            .map_err(failed)
    }

    async fn delay(&self, proxy: &str) -> fdo::Result<u32> {
        // Don't hold the engine lock across a slow network probe.
        let api = self.engine.lock().await.api().map_err(failed)?;
        api.delay(proxy, DELAY_URL, 5000).await.map_err(failed)
    }

    #[zbus(property)]
    async fn state(&self) -> String {
        self.status.borrow().state.as_str().into()
    }

    #[zbus(property)]
    async fn mode(&self) -> String {
        self.status.borrow().mode.as_str().into()
    }

    #[zbus(property)]
    async fn effective_mode(&self) -> String {
        self.status
            .borrow()
            .effective
            .map(|m| m.as_str().into())
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn routing_mode(&self) -> String {
        self.status.borrow().routing_mode.as_str().into()
    }

    #[zbus(property)]
    async fn last_error(&self) -> String {
        self.status.borrow().error.clone()
    }

    #[zbus(property)]
    async fn warnings(&self) -> Vec<String> {
        self.status.borrow().warnings.clone()
    }

    #[zbus(property)]
    async fn can_tun(&self) -> bool {
        self.status.borrow().can_tun
    }

    #[zbus(property)]
    async fn mihomo_path(&self) -> String {
        self.status.borrow().mihomo.clone()
    }

    #[zbus(property)]
    async fn subscription(&self) -> String {
        self.status.borrow().subscription.clone()
    }

    #[zbus(property)]
    async fn overlays(&self) -> String {
        self.status.borrow().overlays.clone()
    }

    #[zbus(property)]
    async fn overlay_path(&self) -> String {
        self.overlay_path.clone()
    }

    #[zbus(property)]
    async fn profiles(&self) -> String {
        self.status.borrow().profiles.clone()
    }

    #[zbus(property)]
    async fn active_target(&self) -> String {
        self.status.borrow().active_target.clone()
    }

    #[zbus(property)]
    async fn auto_fastest(&self) -> bool {
        self.status.borrow().auto_fastest
    }

    #[zbus(property)]
    async fn community_rules(&self) -> bool {
        self.status.borrow().community_rules
    }

    #[zbus(property)]
    async fn dpi_enabled(&self) -> bool {
        self.status.borrow().dpi_enabled
    }

    #[zbus(property)]
    async fn dpi_state(&self) -> String {
        self.status.borrow().dpi_state.clone()
    }

    #[zbus(property)]
    async fn dpi_strategy(&self) -> String {
        self.status.borrow().dpi_strategy.clone()
    }
}

/// How often to check whether the subscription is due.
const SUBSCRIPTION_CHECK: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Best-effort listener for `org.freedesktop.login1.Manager` `PrepareForSleep`
/// (elogind / systemd-logind). On resume (`going_to_sleep == false`), triggers a
/// lightweight health check & reload if the VPN is running.
fn spawn_sleep_listener(engine: Arc<Mutex<Engine>>) {
    tokio::spawn(async move {
        let Ok(sys_bus) = zbus::Connection::system().await else {
            tracing::debug!("system D-Bus unavailable; PrepareForSleep listener disabled");
            return;
        };
        let Ok(proxy) = zbus::Proxy::new(
            &sys_bus,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await
        else {
            tracing::debug!(
                "org.freedesktop.login1 unavailable; PrepareForSleep listener disabled"
            );
            return;
        };
        let Ok(mut stream) = proxy.receive_signal("PrepareForSleep").await else {
            tracing::debug!("could not subscribe to PrepareForSleep");
            return;
        };
        tracing::info!("subscribed to org.freedesktop.login1 PrepareForSleep");
        while let Some(msg) = stream.next().await {
            if let Ok(going_to_sleep) = msg.body().deserialize::<bool>() {
                if !going_to_sleep {
                    engine.lock().await.on_resume().await;
                }
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let paths = Paths::from_env();
    let bus = zbus::Connection::session().await?;
    let engine = Engine::new(paths, bus)?;
    engine.spawn_proc_watcher();
    let mut status = engine.status();
    let overlay_path = engine.overlay_path();
    let engine = Arc::new(Mutex::new(engine));

    let conn = connection::Builder::session()?
        .name(vpnx_client::BUS_NAME)?
        .serve_at(
            vpnx_client::OBJECT_PATH,
            Vpnx {
                engine: engine.clone(),
                status: status.clone(),
                overlay_path,
            },
        )?
        .build()
        .await?;
    tracing::info!("conchy-vpnxd running as {}", vpnx_client::BUS_NAME);

    // Clear any stale Conchy-managed Docker proxy left behind by a previous
    // SIGKILL or power loss only after claiming our well-known D-Bus name (so a
    // duplicate invocation cannot strip an already-running daemon's proxy), and
    // while holding the engine lock so no concurrent D-Bus `Up` can interleave.
    {
        let _guard = engine.lock().await;
        proxy_env::clear_docker(None).await;
    }

    // Turn status changes into PropertiesChanged signals.
    let signals = conn.clone();
    tokio::spawn(async move {
        let iface = match signals
            .object_server()
            .interface::<_, Vpnx>(vpnx_client::OBJECT_PATH)
            .await
        {
            Ok(i) => i,
            Err(e) => return tracing::error!("no interface for signals: {e}"),
        };
        let mut last = status.borrow_and_update().clone();
        while status.changed().await.is_ok() {
            let now = status.borrow_and_update().clone();
            let ctx = iface.signal_emitter();
            let i = iface.get().await;
            if now.state != last.state {
                let _ = i.state_changed(ctx).await;
            }
            if now.mode != last.mode {
                let _ = i.mode_changed(ctx).await;
            }
            if now.effective != last.effective {
                let _ = i.effective_mode_changed(ctx).await;
            }
            if now.routing_mode != last.routing_mode {
                let _ = i.routing_mode_changed(ctx).await;
            }
            if now.error != last.error {
                let _ = i.last_error_changed(ctx).await;
            }
            if now.warnings != last.warnings {
                let _ = i.warnings_changed(ctx).await;
            }
            if now.can_tun != last.can_tun {
                let _ = i.can_tun_changed(ctx).await;
            }
            if now.mihomo != last.mihomo {
                let _ = i.mihomo_path_changed(ctx).await;
            }
            if now.subscription != last.subscription {
                let _ = i.subscription_changed(ctx).await;
            }
            if now.overlays != last.overlays {
                let _ = i.overlays_changed(ctx).await;
            }
            if now.profiles != last.profiles {
                let _ = i.profiles_changed(ctx).await;
            }
            if now.active_target != last.active_target {
                let _ = i.active_target_changed(ctx).await;
            }
            if now.auto_fastest != last.auto_fastest {
                let _ = i.auto_fastest_changed(ctx).await;
            }
            if now.community_rules != last.community_rules {
                let _ = i.community_rules_changed(ctx).await;
            }
            if now.dpi_enabled != last.dpi_enabled {
                let _ = i.dpi_enabled_changed(ctx).await;
            }
            if now.dpi_state != last.dpi_state {
                let _ = i.dpi_state_changed(ctx).await;
            }
            if now.dpi_strategy != last.dpi_strategy {
                let _ = i.dpi_strategy_changed(ctx).await;
            }
            last = now;
        }
    });

    spawn_sleep_listener(engine.clone());

    if engine.lock().await.autoconnect() {
        let engine = engine.clone();
        tokio::spawn(async move {
            tracing::info!("autoconnect is on, bringing the VPN up");
            if let Err(e) = engine.lock().await.up().await {
                tracing::warn!("autoconnect failed: {e:#}");
            }
        });
    }

    {
        let engine = engine.clone();
        tokio::spawn(async move {
            // Give the network a moment after login before the first check.
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            loop {
                engine.lock().await.auto_update_subscription().await;
                tokio::time::sleep(SUBSCRIPTION_CHECK).await;
            }
        });
    }

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("shutting down");
    // Never leave a dead proxy in the session environment or dangling nftables rules.
    let mut eng = engine.lock().await;
    let _ = eng.down().await;
    eng.shutdown_dpi().await;
    Ok(())
}
