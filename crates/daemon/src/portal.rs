//! Pause VPNX for Wi-Fi authentication. Never accept a URL supplied by the AP.
use crate::engine::Engine;
use anyhow::Result;
use futures_util::StreamExt;
use std::{sync::Arc, time::Duration};
use tokio::{
    process::Command,
    sync::Mutex,
    time::{sleep, timeout},
};
use zbus::{zvariant::OwnedObjectPath, Connection, Proxy};

const NM: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";

#[derive(PartialEq, Debug)]
enum Link {
    Portal(String),
    Online,
    Unknown,
}

fn classify(id: String, v4: u32, v6: u32) -> Link {
    match (v4, v6) {
        (2, _) | (_, 2) => Link::Portal(id),
        (4, _) | (_, 4) => Link::Online,
        _ => Link::Unknown,
    }
}

// Read the physical link, not NM's aggregate (which can reflect the VPN).
async fn link(bus: &Connection) -> Result<Link> {
    let nm = Proxy::new(bus, NM, ROOT, NM).await?;
    if !nm.get_property::<bool>("ConnectivityCheckEnabled").await? {
        return Ok(Link::Unknown);
    }
    let paths: Vec<OwnedObjectPath> = nm.call("GetDevices", &()).await?;
    let mut wired = false;
    for path in paths {
        let device = Proxy::new(bus, NM, path, DEVICE).await?;
        let kind = device.get_property::<u32>("DeviceType").await?;
        if !matches!(kind, 1 | 2) || device.get_property::<u32>("State").await? != 100 {
            continue;
        }
        let id = device
            .get_property::<OwnedObjectPath>("ActiveConnection")
            .await?;
        let state = classify(
            id.to_string(),
            device.get_property("Ip4Connectivity").await?,
            device.get_property("Ip6Connectivity").await?,
        );
        if kind == 2 {
            return Ok(state);
        }
        wired |= state == Link::Online;
    }
    Ok(if wired { Link::Online } else { Link::Unknown })
}

#[derive(Default)]
pub struct Session {
    login: Option<String>,
    resume: bool,
    manual_until: Option<tokio::time::Instant>,
}
#[derive(Debug, PartialEq)]
enum Action {
    Wait,
    Open,
    Connect,
}

impl Session {
    fn step(&mut self, link: Link, running: bool) -> Action {
        // The user requested login because detection failed. Do not reconnect
        // on a stale Full result before the browser even gets to the portal.
        if self
            .manual_until
            .is_some_and(|t| t > tokio::time::Instant::now())
        {
            if let Link::Portal(id) = link {
                self.login = Some(id);
                self.manual_until = None;
            }
            return Action::Wait;
        }
        match link {
            Link::Portal(id) if self.login.as_ref() != Some(&id) => {
                self.login = Some(id);
                self.resume |= running;
                Action::Open
            }
            Link::Online => {
                self.login = None;
                if std::mem::take(&mut self.resume) && !running {
                    Action::Connect
                } else {
                    Action::Wait
                }
            }
            _ => Action::Wait,
        }
    }
    pub fn cancel(&mut self) {
        *self = Self::default();
    }
}

fn notify(ru: &'static str, en: &'static str) {
    let ru_locale = std::env::var("LANG").is_ok_and(|l| l.starts_with("ru"));
    let msg = if ru_locale { ru } else { en };
    tokio::spawn(async move {
        let _ = Command::new("notify-send")
            .args(["-t", "7000", "Wi-Fi", msg])
            .status()
            .await;
    });
}

pub fn open(paused: bool) {
    if paused {
        notify(
            "Войдите в сеть. VPN приостановлен для всех приложений.",
            "Sign in to Wi-Fi. VPN paused for all apps.",
        );
    } else {
        notify("Требуется вход в сеть", "Sign in to Wi-Fi");
    }
    tokio::spawn(async move {
        if !Command::new("xdg-open")
            .arg("http://detectportal.firefox.com/canonical.html")
            .status()
            .await
            .is_ok_and(|s| s.success())
        {
            notify(
                "Откройте http://detectportal.firefox.com/canonical.html",
                "Open http://detectportal.firefox.com/canonical.html",
            );
        }
    });
}

pub async fn manual(engine: &mut Engine) -> Result<()> {
    engine.portal.manual_until = Some(tokio::time::Instant::now() + Duration::from_secs(60));
    pause_and_open(engine).await
}

async fn pause_and_open(engine: &mut Engine) -> Result<()> {
    let running = engine.is_running();
    engine.portal.resume |= running;
    engine.portal.login.get_or_insert_with(String::new);
    if running {
        engine.down().await?;
    }
    open(engine.portal.resume);
    Ok(())
}

pub async fn monitor(engine: Arc<Mutex<Engine>>) {
    let mut startup = engine.lock().await.autoconnect();
    loop {
        if let Err(err) = watch(&engine, &mut startup).await {
            tracing::debug!("NetworkManager monitor: {err:#}");
        }
        apply(&engine, Link::Unknown, &mut startup).await;
        sleep(Duration::from_secs(30)).await;
    }
}

async fn watch(engine: &Mutex<Engine>, startup: &mut bool) -> Result<()> {
    let bus = Connection::system().await?;
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(NM)?
        .interface("org.freedesktop.DBus.Properties")?
        .arg(0, DEVICE)?
        .build();
    let mut events = zbus::MessageStream::for_match_rule(rule, &bus, Some(64)).await?;
    let nm = Proxy::new(&bus, NM, ROOT, NM).await?;
    // Give NetworkManager a chance to identify a login page before autoconnect.
    if *startup
        && nm
            .get_property::<bool>("ConnectivityCheckEnabled")
            .await
            .unwrap_or(false)
    {
        let _ = timeout(
            Duration::from_secs(10),
            nm.call::<_, _, u32>("CheckConnectivity", &()),
        )
        .await;
    }
    loop {
        let state = match timeout(Duration::from_secs(5), link(&bus)).await {
            Ok(Ok(s)) => s,
            _ => Link::Unknown,
        };
        let waiting = apply(engine, state, startup).await;
        let delay = Duration::from_secs(if waiting { 10 } else { 90 });
        match timeout(delay, events.next()).await {
            Ok(Some(Ok(_))) => sleep(Duration::from_millis(300)).await,
            Ok(_) => return Ok(()),
            Err(_) if waiting => {
                let _ = timeout(
                    Duration::from_secs(10),
                    nm.call::<_, _, u32>("CheckConnectivity", &()),
                )
                .await;
            }
            Err(_) => {}
        }
    }
}

async fn apply(engine: &Mutex<Engine>, link: Link, startup: &mut bool) -> bool {
    let mut e = engine.lock().await;
    let running = e.is_running();
    let first = std::mem::take(startup);
    e.portal.resume |= first;
    let action = if first && link == Link::Unknown {
        e.portal.resume = false;
        Action::Connect
    } else {
        e.portal.step(link, running)
    };
    match action {
        Action::Open => {
            if let Err(err) = pause_and_open(&mut e).await {
                tracing::warn!("Wi-Fi login: {err:#}");
            }
        }
        Action::Connect => {
            if let Err(err) = e.up().await {
                tracing::warn!("VPN connection failed: {err:#}");
                notify("Не удалось подключить VPN", "VPN connection failed");
            } else if !first {
                notify("VPN снова подключён", "VPN reconnected");
            }
        }
        Action::Wait => {}
    }
    e.portal.login.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reauth_and_resume_once() {
        let mut s = Session::default();
        for _ in 0..2 {
            assert_eq!(s.step(classify("a".into(), 2, 3), true), Action::Open);
            assert_eq!(s.step(classify("a".into(), 2, 3), false), Action::Wait);
            assert_eq!(s.step(classify("a".into(), 3, 0), false), Action::Wait);
            assert_eq!(s.step(classify("a".into(), 4, 3), false), Action::Connect);
            assert_eq!(s.step(Link::Online, false), Action::Wait);
        }
    }
    #[test]
    fn manual_request_ignores_stale_full_and_no_duplicate_tab() {
        let mut s = Session {
            resume: true,
            login: Some(String::new()),
            manual_until: Some(tokio::time::Instant::now() + Duration::from_secs(60)),
        };
        assert_eq!(s.step(Link::Online, false), Action::Wait);
        assert_eq!(s.step(Link::Portal("a".into()), false), Action::Wait);
        assert_eq!(s.step(Link::Online, false), Action::Connect);
    }
    #[test]
    fn disconnected_or_cancelled_stays_off() {
        let mut s = Session::default();
        assert_eq!(s.step(Link::Portal("a".into()), false), Action::Open);
        assert_eq!(s.step(Link::Online, false), Action::Wait);
        s.step(Link::Portal("b".into()), true);
        s.cancel();
        assert_eq!(s.step(Link::Online, false), Action::Wait);
    }
}
