use std::fmt::Display;
use std::future::pending;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use anyhow::Context;
use arborsync_core::control::{
    MasterControlReq, MasterControlResp, SlaveControlReq, SlaveControlResp, SyncWaitResult,
    send_master_control, send_slave_control,
};
use arborsync_core::{LoadedMaster, LoadedSlave};
use serde::Serialize;
use tokio::time::{Instant, Sleep};

use crate::path_dump::{ConfigRole, resolve_config_role};

const STATUS_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

fn print_status<T: Serialize + Display>(status: &T, json: bool) -> anyhow::Result<i32> {
    if json { println!("{}", serde_json::to_string_pretty(status)?); } else { println!("{status}"); }
    Ok(0)
}

pub fn run_status(config: Option<PathBuf>, json: bool) -> anyhow::Result<i32> {
    let (path, role) = resolve_config_role(config, true)?;
    match role {
        ConfigRole::Master => {
            let cfg = LoadedMaster::load(&path).with_context(|| format!("load {}", path.display()))?;
            let sock = cfg.control_socket();
            match send_master_control(sock, &MasterControlReq::Status, STATUS_CONTROL_TIMEOUT)
                .with_context(|| format!("contact master control socket {}", sock.display()))?
            {
                MasterControlResp::Status(st) => print_status(&*st, json),
                MasterControlResp::Error(msg) => anyhow::bail!("{msg}"),
                other => anyhow::bail!("unexpected master control response: {other:?}"),
            }
        }
        ConfigRole::Slave => {
            let cfg = LoadedSlave::load(&path).with_context(|| format!("load {}", path.display()))?;
            let sock = cfg.control_socket();
            match send_slave_control(sock, &SlaveControlReq::Status, STATUS_CONTROL_TIMEOUT)
                .with_context(|| format!("contact slave control socket {}", sock.display()))?
            {
                SlaveControlResp::Status(st) => print_status(&*st, json),
                SlaveControlResp::Error(msg) => anyhow::bail!("{msg}"),
                other => anyhow::bail!("unexpected slave control response: {other:?}"),
            }
        }
    }
}

pub fn run_sync(config: Option<PathBuf>, wait: bool, timeout: u64, path: Option<PathBuf>) -> anyhow::Result<i32> {
    if !wait { anyhow::bail!("pass --wait to wait for synchronization"); }
    let cfg_path = config.unwrap_or_else(crate::daemon::default_slave_config_path);
    let cfg = LoadedSlave::load(&cfg_path).with_context(|| format!("load {}", cfg_path.display()))?;
    let sock = cfg.control_socket();
    let req = SlaveControlReq::SyncWait { path, cwd: std::env::current_dir().ok(), timeout_secs: timeout };
    match send_slave_control(sock, &req, Duration::from_secs(timeout.saturating_add(5))) {
        Ok(SlaveControlResp::SyncWait(res)) => Ok(res.exit_code()),
        Ok(SlaveControlResp::Error(msg)) => anyhow::bail!("{msg}"),
        Ok(other) => anyhow::bail!("unexpected slave control response: {other:?}"),
        Err(err) if err.is_offline() => {
            eprintln!("slave daemon is not running ({})", sock.display());
            Ok(SyncWaitResult::NotConnected.exit_code())
        }
        Err(err) => Err(err).with_context(|| format!("contact slave control socket {}", sock.display())),
    }
}

pub struct Clock {
    last: Instant,
    seconds: u64,
    sleep: Pin<Box<Sleep>>,
}

impl Clock {
    pub fn new(seconds: u64) -> Self {
        let now = Instant::now();
        let due = if seconds == 0 { now } else { now + Duration::from_secs(seconds) };
        Self { last: now, seconds, sleep: Box::pin(tokio::time::sleep_until(due)) }
    }

    pub fn set_interval(&mut self, seconds: u64) {
        if self.seconds == seconds { return; }
        let was_off = self.seconds == 0;
        self.seconds = seconds;
        if seconds > 0 {
            if was_off { self.last = Instant::now(); }
            self.sleep.as_mut().reset(self.last + Duration::from_secs(seconds));
        }
    }

    pub async fn tick(&mut self) {
        if self.seconds == 0 { pending::<()>().await; return; }
        self.sleep.as_mut().await;
        self.last = Instant::now();
        self.sleep.as_mut().reset(self.last + Duration::from_secs(self.seconds));
    }
}
