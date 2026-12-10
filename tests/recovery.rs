use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use arborsync_core::config::{
    CheckoutConfig, MasterConfig, MasterTransport, SlaveAcl, SlaveConfig, TransportKind,
};
use arborsync_core::test_support::SyncSandbox;
use arborsync_core::tune::TuneSpec;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arborsync"))
}

fn write_toml(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("config parent");
    }
    fs::write(path, text).expect("write toml");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn keygen(out: &Path) -> String {
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).expect("key parent");
    }
    let output = bin().args(["keygen", "--out"]).arg(out).output().unwrap();
    assert!(
        output.status.success(),
        "keygen --out {}: {}",
        out.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("keygen stdout")
        .trim()
        .to_string()
}

fn spawn_logged(args: &[&str], log: &Path) -> Child {
    let stderr = File::create(log).unwrap_or_else(|err| panic!("create {}: {err}", log.display()));
    bin()
        .args(args)
        .env("ARBORSYNC_LOG_LEVEL", "info")
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap_or_else(|err| panic!("spawn {}: {err}", args.join(" ")))
}

fn wait_log(child: &mut Child, log: &Path, needle: &str, timeout: Duration) -> String {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "process exited {status} before {needle:?}\n{}",
                fs::read_to_string(log).unwrap_or_default()
            );
        }
        let text = fs::read_to_string(log).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        if start.elapsed() > timeout {
            panic!(
                "timed out waiting for {needle:?} in {}\n{text}",
                log.display()
            );
        }
        sleep(Duration::from_millis(50));
    }
}

fn wait_until(desc: &str, timeout: Duration, mut pred: impl FnMut() -> bool, logs: impl Fn() -> String) {
    let start = Instant::now();
    loop {
        if pred() {
            return;
        }
        if start.elapsed() > timeout {
            panic!("timed out waiting for {desc}\n{}", logs());
        }
        sleep(Duration::from_millis(50));
    }
}

fn listen_addr(log: &str) -> String {
    for line in log.lines() {
        if let Some((_, addr)) = line.split_once("listening on ") {
            return addr.trim().to_string();
        }
    }
    panic!("no listen address in master log\n{log}");
}

fn run_ok(args: &[&str]) -> String {
    let out = bin().args(args).output().expect("run arborsync");
    assert!(
        out.status.success(),
        "arborsync {} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 stdout")
}

struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn inner(&mut self) -> &mut Child {
        self.0.as_mut().expect("child")
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn write_slave_config(
    sandbox: &SyncSandbox,
    slave_id: &str,
    master_addr: &str,
    master_pub: &str,
    slave_key: &Path,
    local: &Path,
) -> PathBuf {
    let cfg = SlaveConfig {
        slave_id: slave_id.into(),
        master_addr: master_addr.into(),
        transport: TransportKind::Quic,
        master_public_keys: vec![master_pub.into()],
        slave_key_path: slave_key.to_string_lossy().into_owned(),
        db_path: sandbox.slave_db(slave_id).to_string_lossy().into_owned(),
        log_level: "info".into(),
        watcher_debounce_ms: 200,
        rescan_interval_seconds: 3600,
        status_interval_seconds: 0,
        max_checkouts_per_slave: 100,
        peer_socket: None,
        peer_socket_mode: None,
        control_socket: None,
        control_socket_mode: None,
        checkouts: vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        tune: TuneSpec::default(),
    };
    let path = sandbox.slave_root(slave_id).join("slave.toml");
    write_toml(&path, &cfg.to_toml().expect("slave toml"));
    path
}

#[test]
fn live_online_recovery_cli_dry_run_wait_propagation_and_fresh_quarantine() {
    let sandbox = SyncSandbox::new();
    let master_key = sandbox.path().join("master/master.key");
    let alice_key = sandbox.slave_root("dev-alice").join("slave.key");
    let bob_key = sandbox.slave_root("dev-bob").join("slave.key");
    let carol_key = sandbox.slave_root("dev-carol").join("slave.key");
    let master_pub = keygen(&master_key);
    let alice_pub = keygen(&alice_key);
    let bob_pub = keygen(&bob_key);
    let carol_pub = keygen(&carol_key);

    let central_src = sandbox.central_root().join("src");
    fs::create_dir_all(&central_src).unwrap();
    let alice_local = sandbox.add_checkout("dev-alice", "src");
    let bob_local = sandbox.add_checkout("dev-bob", "src");
    let carol_local = sandbox.add_checkout("dev-carol", "src");

    fs::write(central_src.join("shared.txt"), b"v1-good").unwrap();

    let master_cfg = MasterConfig {
        central_root: sandbox.central_root().to_string_lossy().into_owned(),
        listen_addr: "127.0.0.1:0".into(),
        transport: MasterTransport::Both,
        master_key_path: master_key.to_string_lossy().into_owned(),
        db_path: sandbox.master_db().to_string_lossy().into_owned(),
        log_level: "info".into(),
        watcher_debounce_ms: 200,
        rescan_interval_seconds: 3600,
        status_interval_seconds: 0,
        max_checkouts_per_slave: 100,
        max_connections: 100,
        max_connection_attempts_per_minute: 60,
        control_socket: None,
        control_socket_mode: None,
        slaves: vec![
            SlaveAcl {
                id: "dev-alice".into(),
                public_keys: vec![alice_pub],
                allowed_prefixes: vec!["/src".into()],
            },
            SlaveAcl {
                id: "dev-bob".into(),
                public_keys: vec![bob_pub],
                allowed_prefixes: vec!["/src".into()],
            },
            SlaveAcl {
                id: "dev-carol".into(),
                public_keys: vec![carol_pub],
                allowed_prefixes: vec!["/src".into()],
            },
        ],
        tune: TuneSpec::default(),
    };
    let master_cfg_path = sandbox.master_config_path();
    write_toml(&master_cfg_path, &master_cfg.to_toml().unwrap());

    let master_log = sandbox.path().join("master.log");
    let alice_log = sandbox.path().join("alice.log");
    let bob_log = sandbox.path().join("bob.log");
    let carol_log = sandbox.path().join("carol.log");

    let mut master = KillOnDrop::new(spawn_logged(
        &["master", "--config", master_cfg_path.to_str().unwrap()],
        &master_log,
    ));
    let master_text = wait_log(master.inner(), &master_log, "listening on ", Duration::from_secs(10));
    let addr = listen_addr(&master_text);

    let alice_cfg_path = write_slave_config(
        &sandbox,
        "dev-alice",
        &addr,
        &master_pub,
        &alice_key,
        &alice_local,
    );
    let bob_cfg_path = write_slave_config(
        &sandbox,
        "dev-bob",
        &addr,
        &master_pub,
        &bob_key,
        &bob_local,
    );
    let carol_cfg_path = write_slave_config(
        &sandbox,
        "dev-carol",
        &addr,
        &master_pub,
        &carol_key,
        &carol_local,
    );

    let mut alice = KillOnDrop::new(spawn_logged(
        &["slave", "--config", alice_cfg_path.to_str().unwrap()],
        &alice_log,
    ));
    let mut bob = KillOnDrop::new(spawn_logged(
        &["slave", "--config", bob_cfg_path.to_str().unwrap()],
        &bob_log,
    ));
    wait_log(alice.inner(), &alice_log, "connected to ", Duration::from_secs(10));
    wait_log(bob.inner(), &bob_log, "connected to ", Duration::from_secs(10));

    let dump_logs = || {
        format!(
            "--- master ---\n{}\n--- alice ---\n{}\n--- bob ---\n{}\n--- carol ---\n{}",
            fs::read_to_string(&master_log).unwrap_or_default(),
            fs::read_to_string(&alice_log).unwrap_or_default(),
            fs::read_to_string(&bob_log).unwrap_or_default(),
            fs::read_to_string(&carol_log).unwrap_or_default(),
        )
    };

    wait_until(
        "initial v1 sync",
        Duration::from_secs(10),
        || {
            fs::read(alice_local.join("shared.txt")).ok().as_deref() == Some(b"v1-good")
                && fs::read(bob_local.join("shared.txt")).ok().as_deref() == Some(b"v1-good")
        },
        dump_logs,
    );

    let push_out = run_ok(&[
        "recover",
        "push",
        "--config",
        alice_cfg_path.to_str().unwrap(),
        "--checkout",
        "src",
    ]);
    let token = push_out
        .lines()
        .find_map(|l| l.trim().strip_prefix("token:").map(|t| t.trim().to_string()))
        .expect("token printed by recover push");

    fs::write(central_src.join("shared.txt"), b"v2-corrupt").unwrap();
    fs::write(central_src.join("junk.txt"), b"delete-me").unwrap();
    fs::create_dir_all(central_src.join("junk_dir")).unwrap();
    fs::write(central_src.join("junk_dir/deep.txt"), b"deep-junk").unwrap();
    wait_until(
        "corrupt central fanned out to bob",
        Duration::from_secs(10),
        || {
            fs::read(bob_local.join("shared.txt")).ok().as_deref() == Some(b"v2-corrupt")
                && bob_local.join("junk_dir/deep.txt").exists()
        },
        dump_logs,
    );
    assert_eq!(fs::read(alice_local.join("shared.txt")).unwrap(), b"v1-good");
    assert!(!alice_local.join("junk.txt").exists());
    fs::write(alice_local.join("alice_only.txt"), b"from-alice").unwrap();
    sleep(Duration::from_millis(250));

    let preview_out = run_ok(&[
        "recover",
        "start",
        "--config",
        master_cfg_path.to_str().unwrap(),
        "--slave",
        "dev-alice",
        "--checkout",
        "src",
        "--prefix",
        "/src",
        "--token",
        &token,
        "--dry-run",
    ]);
    assert!(
        preview_out.contains("creates: 1") && preview_out.contains("replaces: 1"),
        "unexpected preview output:\n{preview_out}"
    );
    assert_eq!(fs::read(central_src.join("shared.txt")).unwrap(), b"v2-corrupt");
    assert!(!central_src.join("alice_only.txt").exists());

    let start_out = run_ok(&[
        "recover",
        "start",
        "--config",
        master_cfg_path.to_str().unwrap(),
        "--slave",
        "dev-alice",
        "--checkout",
        "src",
        "--prefix",
        "/src",
        "--token",
        &token,
        "--wait",
        "--include-connected-slaves",
        "--timeout",
        "20",
    ]);
    assert!(
        start_out.contains("phase=sealed"),
        "expected sealed status:\n{start_out}"
    );

    for root in [&central_src, &bob_local] {
        assert_eq!(fs::read(root.join("shared.txt")).unwrap(), b"v1-good");
        assert_eq!(fs::read(root.join("alice_only.txt")).unwrap(), b"from-alice");
        assert!(!root.join("junk.txt").exists());
        assert!(!root.join("junk_dir").exists());
    }

    let epochs_out = run_ok(&[
        "recover",
        "epochs",
        "--config",
        master_cfg_path.to_str().unwrap(),
    ]);
    assert!(epochs_out.contains("prefix=/src") && epochs_out.contains("phase=sealed"));
    let alice_status = run_ok(&[
        "recover",
        "status",
        "--config",
        alice_cfg_path.to_str().unwrap(),
    ]);
    assert!(!alice_status.contains("source_push="));

    fs::write(carol_local.join("shared.txt"), b"carol-old-stale").unwrap();
    fs::write(carol_local.join("carol_extra.txt"), b"carol-local").unwrap();
    let mut carol = KillOnDrop::new(spawn_logged(
        &["slave", "--config", carol_cfg_path.to_str().unwrap()],
        &carol_log,
    ));
    wait_log(carol.inner(), &carol_log, "connected to ", Duration::from_secs(10));
    wait_until(
        "carol reported quarantined on master",
        Duration::from_secs(10),
        || {
            let status = run_ok(&[
                "recover",
                "status",
                "--config",
                master_cfg_path.to_str().unwrap(),
            ]);
            status.contains("slave=dev-carol") && status.contains("quarantined")
        },
        dump_logs,
    );
    assert_eq!(fs::read(central_src.join("shared.txt")).unwrap(), b"v1-good");
    assert!(!central_src.join("carol_extra.txt").exists());
    assert_eq!(
        fs::read(carol_local.join("shared.txt")).unwrap(),
        b"carol-old-stale"
    );

    let adopt_out = run_ok(&[
        "recover",
        "adopt-central",
        "--config",
        carol_cfg_path.to_str().unwrap(),
        "--checkout",
        "src",
    ]);
    assert!(adopt_out.contains("released quarantine"));
    wait_until(
        "carol converged to authoritative tree",
        Duration::from_secs(10),
        || {
            fs::read(carol_local.join("shared.txt")).ok().as_deref() == Some(b"v1-good")
                && fs::read(carol_local.join("alice_only.txt")).ok().as_deref()
                    == Some(b"from-alice")
                && !carol_local.join("carol_extra.txt").exists()
        },
        dump_logs,
    );
    assert!(
        fs::read_dir(carol_local.join(".arborsync-conflicts"))
            .unwrap()
            .count()
            > 0
    );
}

#[test]
fn offline_slave_recover_push_status_and_cancel_work_via_redb_fallback() {
    let sandbox = SyncSandbox::new();
    let slave_key = sandbox.slave_root("dev-alice").join("slave.key");
    let _ = keygen(&slave_key);
    let local = sandbox.add_checkout("dev-alice", "src");
    let cfg_path = write_slave_config(
        &sandbox,
        "dev-alice",
        "127.0.0.1:4433",
        &format!("hex:{}", "01".repeat(32)),
        &slave_key,
        &local,
    );

    let push_out = run_ok(&[
        "recover",
        "push",
        "--config",
        cfg_path.to_str().unwrap(),
        "--checkout",
        "src",
        "--token",
        "rec-1234abcd",
    ]);
    assert!(push_out.contains("token:    rec-1234abcd"));
    assert!(push_out.contains("daemon is offline"));

    let status_out = run_ok(&[
        "recover",
        "status",
        "--config",
        cfg_path.to_str().unwrap(),
    ]);
    assert!(status_out.contains("daemon offline"));
    assert!(status_out.contains("source_push=armed"));
    assert!(status_out.contains("token=rec-1234abcd"));

    let cancel_out = run_ok(&[
        "recover",
        "cancel",
        "--config",
        cfg_path.to_str().unwrap(),
        "--checkout",
        "src",
    ]);
    assert!(cancel_out.contains("cancelled authoritative recovery push"));

    let status_after = run_ok(&[
        "recover",
        "status",
        "--config",
        cfg_path.to_str().unwrap(),
    ]);
    assert!(!status_after.contains("source_push="));
}
