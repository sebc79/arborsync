use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

fn listen_addr(log: &str) -> String {
    for line in log.lines() {
        if let Some((_, addr)) = line.split_once("listening on ") {
            return addr.trim().to_string();
        }
    }
    panic!("no listen address in master log\n{log}");
}

fn wait_bytes(path: &Path, expected: &[u8], timeout: Duration, logs: impl Fn() -> String) {
    let start = Instant::now();
    loop {
        if fs::read(path).ok().as_deref() == Some(expected) {
            return;
        }
        if start.elapsed() > timeout {
            panic!(
                "timed out waiting for {} to become {:?}\n{}",
                path.display(),
                expected,
                logs()
            );
        }
        sleep(Duration::from_millis(50));
    }
}

struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn inner(&mut self) -> &mut Child {
        self.0.as_mut().expect("child")
    }

    fn into_inner(mut self) -> Child {
        self.0.take().expect("child")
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

struct DaemonPair {
    _sandbox: SyncSandbox,
    master: Child,
    slave: Child,
    master_log: PathBuf,
    slave_log: PathBuf,
    central_root: PathBuf,
    local: PathBuf,
}

impl DaemonPair {
    fn start() -> Self {
        Self::start_with_transport(TransportKind::Quic, |_| {}, |_| {})
    }

    fn start_with_local(prefill: impl FnOnce(&Path)) -> Self {
        Self::start_with_transport(TransportKind::Quic, |_| {}, prefill)
    }

    fn start_with_trees(
        prefill_central: impl FnOnce(&Path),
        prefill_local: impl FnOnce(&Path),
    ) -> Self {
        Self::start_with_transport(TransportKind::Quic, prefill_central, prefill_local)
    }

    fn start_tcp() -> Self {
        Self::start_with_transport(TransportKind::Tcp, |_| {}, |_| {})
    }

    fn start_with_transport(
        transport: TransportKind,
        prefill_central: impl FnOnce(&Path),
        prefill_local: impl FnOnce(&Path),
    ) -> Self {
        let sandbox = SyncSandbox::new();
        let local = sandbox.add_checkout("dev-alice", "src");
        let master_key = sandbox.path().join("master/master.key");
        let slave_key = sandbox.slave_root("dev-alice").join("slave.key");
        let master_pub = keygen(&master_key);
        let slave_pub = keygen(&slave_key);

        let master_cfg = MasterConfig {
            central_root: sandbox.central_root().to_string_lossy().into_owned(),
            listen_addr: "127.0.0.1:0".into(),
            transport: transport.into(),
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
            slaves: vec![SlaveAcl {
                id: "dev-alice".into(),
                public_keys: vec![slave_pub],
                allowed_prefixes: vec!["/src".into()],
            }],
            tune: TuneSpec::default(),
        };
        let central_src = sandbox.central_root().join("src");
        fs::create_dir_all(&central_src).expect("central src");
        prefill_central(&central_src);
        let master_cfg_path = sandbox.master_config_path();
        write_toml(
            &master_cfg_path,
            &master_cfg.to_toml().expect("master toml"),
        );

        let master_log = sandbox.path().join("master.log");
        let slave_log = sandbox.path().join("slave.log");
        let mut master = KillOnDrop::new(spawn_logged(
            &[
                "master",
                "--config",
                master_cfg_path.to_str().expect("utf8"),
            ],
            &master_log,
        ));
        let master_text = wait_log(
            master.inner(),
            &master_log,
            "listening on ",
            Duration::from_secs(10),
        );
        let master_addr = listen_addr(&master_text);

        let slave_cfg = SlaveConfig {
            slave_id: "dev-alice".into(),
            master_addr,
            transport,
            slave_key_path: slave_key.to_string_lossy().into_owned(),
            master_public_keys: vec![master_pub],
            db_path: sandbox.slave_db("dev-alice").to_string_lossy().into_owned(),
            log_level: "info".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 3600,
            status_interval_seconds: 0,
            control_socket: None,
            control_socket_mode: None,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: local.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        let slave_cfg_path = sandbox.slave_root("dev-alice").join("slave.toml");
        write_toml(&slave_cfg_path, &slave_cfg.to_toml().expect("slave toml"));
        prefill_local(&local);

        let mut slave = KillOnDrop::new(spawn_logged(
            &["slave", "--config", slave_cfg_path.to_str().expect("utf8")],
            &slave_log,
        ));
        wait_log(
            slave.inner(),
            &slave_log,
            "connected to ",
            Duration::from_secs(10),
        );

        Self {
            central_root: sandbox.central_root(),
            _sandbox: sandbox,
            master: master.into_inner(),
            slave: slave.into_inner(),
            master_log,
            slave_log,
            local,
        }
    }

    fn log_tails(&self) -> String {
        format!(
            "master log:\n{}\nslave log:\n{}",
            fs::read_to_string(&self.master_log).unwrap_or_default(),
            fs::read_to_string(&self.slave_log).unwrap_or_default()
        )
    }

    fn kill_both(&mut self) {
        let _ = self.master.kill();
        let _ = self.slave.kill();
        let _ = self.master.wait();
        let _ = self.slave.wait();
    }
}

impl Drop for DaemonPair {
    fn drop(&mut self) {
        self.kill_both();
    }
}

#[test]
fn slave_write_after_connect_appears_on_master() {
    let mut pair = DaemonPair::start();
    fs::write(pair.local.join("hello.txt"), b"from-slave").expect("write slave hello.txt");
    wait_bytes(
        &pair.central_root.join("src/hello.txt"),
        b"from-slave",
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn leftover_nested_drop_appears_on_master() {
    let mut pair = DaemonPair::start_with_local(|local| {
        for dir_n in 0..16 {
            let dir = local.join(format!("d{dir_n:02}"));
            fs::create_dir_all(&dir).expect("leftover dir");
            for file_n in 0..16 {
                fs::write(
                    dir.join(format!("f{file_n:02}.txt")),
                    format!("d{dir_n:02}-f{file_n:02}"),
                )
                .expect("leftover file");
            }
        }
    });
    wait_bytes(
        &pair.central_root.join("src/d15/f15.txt"),
        b"d15-f15",
        Duration::from_secs(60),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn leftover_overlap_pulls_master_copy() {
    let mut pair = DaemonPair::start_with_trees(
        |central| {
            let owned = central.join("owned");
            fs::create_dir_all(&owned).expect("central owned");
            for i in 0..16 {
                fs::write(
                    owned.join(format!("o{i:02}.txt")),
                    format!("master-owned-{i:02}"),
                )
                .expect("central owned file");
            }
        },
        |local| {
            let owned = local.join("owned");
            fs::create_dir_all(&owned).expect("local owned");
            for i in 0..16 {
                fs::write(
                    owned.join(format!("o{i:02}.txt")),
                    format!("slave-lost-{i:02}"),
                )
                .expect("local owned file");
            }
            for dir_n in 0..16 {
                let dir = local.join(format!("d{dir_n:02}"));
                fs::create_dir_all(&dir).expect("leftover dir");
                for file_n in 0..16 {
                    fs::write(
                        dir.join(format!("f{file_n:02}.txt")),
                        format!("d{dir_n:02}-f{file_n:02}"),
                    )
                    .expect("leftover file");
                }
            }
        },
    );
    wait_bytes(
        &pair.local.join("owned/o15.txt"),
        b"master-owned-15",
        Duration::from_secs(60),
        || pair.log_tails(),
    );
    wait_bytes(
        &pair.central_root.join("src/d15/f15.txt"),
        b"d15-f15",
        Duration::from_secs(60),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn master_write_after_connect_appears_on_slave() {
    let mut pair = DaemonPair::start();
    let dest = pair.central_root.join("src/from-master.txt");
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).expect("central src");
    }
    fs::write(&dest, b"from-master").expect("write master from-master.txt");
    wait_bytes(
        &pair.local.join("from-master.txt"),
        b"from-master",
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn tcp_slave_write_after_connect_appears_on_master() {
    let mut pair = DaemonPair::start_tcp();
    fs::write(pair.local.join("hello.txt"), b"from-slave-tcp").expect("write slave hello.txt");
    wait_bytes(
        &pair.central_root.join("src/hello.txt"),
        b"from-slave-tcp",
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn tcp_master_write_after_connect_appears_on_slave() {
    let mut pair = DaemonPair::start_tcp();
    let dest = pair.central_root.join("src/from-master-tcp.txt");
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).expect("central src");
    }
    fs::write(&dest, b"from-master-tcp").expect("write master from-master-tcp.txt");
    wait_bytes(
        &pair.local.join("from-master-tcp.txt"),
        b"from-master-tcp",
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn tcp_leftover_overlap_pulls_master_copy() {
    let mut pair = DaemonPair::start_with_transport(
        TransportKind::Tcp,
        |central| {
            let owned = central.join("owned");
            fs::create_dir_all(&owned).expect("central owned");
            for i in 0..16 {
                fs::write(
                    owned.join(format!("o{i:02}.txt")),
                    format!("master-owned-{i:02}"),
                )
                .expect("central owned file");
            }
        },
        |local| {
            let owned = local.join("owned");
            fs::create_dir_all(&owned).expect("local owned");
            for i in 0..16 {
                fs::write(
                    owned.join(format!("o{i:02}.txt")),
                    format!("slave-lost-{i:02}"),
                )
                .expect("local owned file");
            }
            for dir_n in 0..16 {
                let dir = local.join(format!("d{dir_n:02}"));
                fs::create_dir_all(&dir).expect("leftover dir");
                for file_n in 0..16 {
                    fs::write(
                        dir.join(format!("f{file_n:02}.txt")),
                        format!("d{dir_n:02}-f{file_n:02}"),
                    )
                    .expect("leftover file");
                }
            }
        },
    );
    wait_bytes(
        &pair.local.join("owned/o15.txt"),
        b"master-owned-15",
        Duration::from_secs(60),
        || pair.log_tails(),
    );
    wait_bytes(
        &pair.central_root.join("src/d15/f15.txt"),
        b"d15-f15",
        Duration::from_secs(60),
        || pair.log_tails(),
    );
    pair.kill_both();
}

#[test]
fn mixed_quic_and_tcp_slaves_sync_through_one_master() {
    let sandbox = SyncSandbox::new();
    let alice_local = sandbox.add_checkout("dev-alice", "src");
    let bob_local = sandbox.add_checkout("dev-bob", "src");
    let master_key = sandbox.path().join("master/master.key");
    let alice_key = sandbox.slave_root("dev-alice").join("slave.key");
    let bob_key = sandbox.slave_root("dev-bob").join("slave.key");
    let master_pub = keygen(&master_key);
    let alice_pub = keygen(&alice_key);
    let bob_pub = keygen(&bob_key);

    fs::create_dir_all(sandbox.central_root().join("src")).expect("central src");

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
        ],
        tune: TuneSpec::default(),
    };
    let master_cfg_path = sandbox.master_config_path();
    write_toml(&master_cfg_path, &master_cfg.to_toml().expect("master toml"));

    let master_log = sandbox.path().join("master.log");
    let alice_log = sandbox.path().join("alice.log");
    let bob_log = sandbox.path().join("bob.log");

    let mut master = KillOnDrop::new(spawn_logged(
        &["master", "--config", master_cfg_path.to_str().expect("utf8")],
        &master_log,
    ));
    let master_text = wait_log(
        master.inner(),
        &master_log,
        "listening on ",
        Duration::from_secs(10),
    );
    let master_addr = listen_addr(&master_text);

    let make_slave_cfg = |id: &str, transport: TransportKind, key: &Path, local: &Path| {
        let cfg = SlaveConfig {
            slave_id: id.into(),
            master_addr: master_addr.clone(),
            transport,
            slave_key_path: key.to_string_lossy().into_owned(),
            master_public_keys: vec![master_pub.clone()],
            db_path: sandbox.slave_db(id).to_string_lossy().into_owned(),
            log_level: "info".into(),
            max_checkouts_per_slave: 100,
            watcher_debounce_ms: 200,
            rescan_interval_seconds: 3600,
            status_interval_seconds: 0,
            control_socket: None,
            control_socket_mode: None,
            checkouts: vec![CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: local.to_string_lossy().into_owned(),
            }],
            tune: TuneSpec::default(),
        };
        let path = sandbox.slave_root(id).join("slave.toml");
        write_toml(&path, &cfg.to_toml().expect("slave toml"));
        path
    };

    let alice_cfg_path = make_slave_cfg("dev-alice", TransportKind::Quic, &alice_key, &alice_local);
    let bob_cfg_path = make_slave_cfg("dev-bob", TransportKind::Tcp, &bob_key, &bob_local);

    let mut alice = KillOnDrop::new(spawn_logged(
        &["slave", "--config", alice_cfg_path.to_str().expect("utf8")],
        &alice_log,
    ));
    let mut bob = KillOnDrop::new(spawn_logged(
        &["slave", "--config", bob_cfg_path.to_str().expect("utf8")],
        &bob_log,
    ));
    wait_log(alice.inner(), &alice_log, "connected to ", Duration::from_secs(10));
    wait_log(bob.inner(), &bob_log, "connected to ", Duration::from_secs(10));

    let logs = || {
        format!(
            "master:\n{}\nalice (quic):\n{}\nbob (tcp):\n{}",
            fs::read_to_string(&master_log).unwrap_or_default(),
            fs::read_to_string(&alice_log).unwrap_or_default(),
            fs::read_to_string(&bob_log).unwrap_or_default(),
        )
    };

    // 1. QUIC slave -> master -> TCP slave.
    fs::write(alice_local.join("from-quic.txt"), b"hello-from-quic").unwrap();
    wait_bytes(
        &bob_local.join("from-quic.txt"),
        b"hello-from-quic",
        Duration::from_secs(20),
        logs,
    );

    // 2. TCP slave -> master -> QUIC slave.
    fs::write(bob_local.join("from-tcp.txt"), b"hello-from-tcp").unwrap();
    wait_bytes(
        &alice_local.join("from-tcp.txt"),
        b"hello-from-tcp",
        Duration::from_secs(20),
        logs,
    );

    // 3. Master -> both QUIC and TCP slaves.
    fs::write(sandbox.central_root().join("src/from-master.txt"), b"hello-from-master").unwrap();
    wait_bytes(
        &alice_local.join("from-master.txt"),
        b"hello-from-master",
        Duration::from_secs(20),
        logs,
    );
    wait_bytes(
        &bob_local.join("from-master.txt"),
        b"hello-from-master",
        Duration::from_secs(20),
        logs,
    );

    // 4. Switch alice from QUIC to TCP against the same running master without restarting master.
    drop(alice);
    let alice_tcp_cfg_path =
        make_slave_cfg("dev-alice", TransportKind::Tcp, &alice_key, &alice_local);
    let alice_tcp_log = sandbox.path().join("alice-tcp.log");
    let mut alice_tcp = KillOnDrop::new(spawn_logged(
        &[
            "slave",
            "--config",
            alice_tcp_cfg_path.to_str().expect("utf8"),
        ],
        &alice_tcp_log,
    ));
    wait_log(
        alice_tcp.inner(),
        &alice_tcp_log,
        "connected to ",
        Duration::from_secs(10),
    );
    fs::write(alice_local.join("after-switch.txt"), b"now-over-tcp").unwrap();
    wait_bytes(
        &bob_local.join("after-switch.txt"),
        b"now-over-tcp",
        Duration::from_secs(20),
        || {
            format!(
                "{}\nalice (after switch to tcp):\n{}",
                logs(),
                fs::read_to_string(&alice_tcp_log).unwrap_or_default(),
            )
        },
    );
}

#[test]
fn tcp_dir_rename_and_recreate_swap_preserves_new_files() {
    let mut pair = DaemonPair::start_tcp();
    let staging = pair._sandbox.path().join("staging-store");

    let initial_commit = b"204070704bac788cbdf56ca0a1272f786fecf12a\n";
    let initial_store = vec![0x11u8; 64 * 1024];
    fs::create_dir_all(pair.local.join("frt/store-bin-head/release")).unwrap();
    fs::write(
        pair.local.join("frt/store-bin-head/release/store"),
        &initial_store,
    )
    .unwrap();
    fs::write(pair.local.join("frt/store-bin-head/COMMIT"), initial_commit).unwrap();

    wait_bytes(
        &pair.central_root.join("src/frt/store-bin-head/COMMIT"),
        initial_commit,
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    wait_bytes(
        &pair
            .central_root
            .join("src/frt/store-bin-head/release/store"),
        &initial_store,
        Duration::from_secs(20),
        || pair.log_tails(),
    );
    sleep(Duration::from_millis(500));

    let mut prev_tag = "20407070".to_string();
    let mut prev_commit = initial_commit.to_vec();
    let mut prev_store = initial_store;

    for round in 1..=3u8 {
        let next_tag = format!("4e3df90{round}");
        let next_commit = format!("{next_tag}2c7ba4aa2bd39be16a54b71c3bf0cfa3\n").into_bytes();
        let next_store = vec![0x20u8 + round; 64 * 1024 + (round as usize) * 137];
        fs::write(&staging, &next_store).unwrap();
        pair._sandbox
            .tree(pair._sandbox.path())
            .set_mtime_ns("staging-store", 1_700_000_000_000_000_000 + i64::from(round) * 1_000_000_000);

        let head = pair.local.join("frt/store-bin-head");
        let backup = pair.local.join(format!("frt/store-bin-head.{prev_tag}"));
        let status = Command::new("sh")
            .arg("-ec")
            .arg(
                "mv \"$1\" \"$2\" && mkdir -p \"$1/release\" && cp -p \"$3\" \"$1/release/store\" && printf '%s' \"$4\" > \"$1/COMMIT\"",
            )
            .arg("swap")
            .arg(&head)
            .arg(&backup)
            .arg(&staging)
            .arg(std::str::from_utf8(&next_commit).unwrap())
            .status()
            .expect("run swap shell command");
        assert!(status.success(), "swap round {round} failed");

        wait_bytes(
            &pair.central_root.join("src/frt/store-bin-head/COMMIT"),
            &next_commit,
            Duration::from_secs(20),
            || pair.log_tails(),
        );
        wait_bytes(
            &pair
                .central_root
                .join("src/frt/store-bin-head/release/store"),
            &next_store,
            Duration::from_secs(20),
            || pair.log_tails(),
        );
        wait_bytes(
            &pair
                .central_root
                .join(format!("src/frt/store-bin-head.{prev_tag}/COMMIT")),
            &prev_commit,
            Duration::from_secs(20),
            || pair.log_tails(),
        );
        wait_bytes(
            &pair
                .central_root
                .join(format!("src/frt/store-bin-head.{prev_tag}/release/store")),
            &prev_store,
            Duration::from_secs(20),
            || pair.log_tails(),
        );
        sleep(Duration::from_millis(500));

        assert_eq!(
            fs::read(head.join("COMMIT")).unwrap(),
            next_commit,
            "round {round}: slave live COMMIT cleared or altered"
        );
        assert_eq!(
            fs::read(head.join("release/store")).unwrap(),
            next_store,
            "round {round}: slave live release/store cleared or altered"
        );
        assert_eq!(
            fs::read(backup.join("COMMIT")).unwrap(),
            prev_commit,
            "round {round}: slave backup COMMIT altered"
        );

        let conflicts_dir = pair.local.join(".arborsync-conflicts");
        let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            conflict_entries.is_empty(),
            "round {round}: unexpected conflict sidecars: {conflict_entries:?}\n{}",
            pair.log_tails()
        );

        prev_tag = next_tag;
        prev_commit = next_commit;
        prev_store = next_store;
    }

    let logs = pair.log_tails();
    assert!(
        !logs.contains("missing_hash"),
        "unexpected missing_hash in daemon logs:\n{logs}"
    );
    pair.kill_both();
}

#[test]
fn cold_start_identical_large_files_with_mtime_drift_settle_idle_over_tcp_without_bulk_downloads() {
    let sandbox = SyncSandbox::new();
    let shared_local = sandbox.add_checkout("grok-bot-box", "shared");
    let knowledge_local = sandbox.add_checkout("grok-bot-box", "knowledge");
    let master_key = sandbox.path().join("master/master.key");
    let slave_key = sandbox.slave_root("grok-bot-box").join("slave.key");
    let master_pub = keygen(&master_key);
    let slave_pub = keygen(&slave_key);

    let central_shared = sandbox.central_root().join("shared");
    let central_knowledge = sandbox.central_root().join("knowledge");
    fs::create_dir_all(&central_shared).unwrap();
    fs::create_dir_all(&central_knowledge).unwrap();

    // Three byte-identical large files differing only in mtime (10 Dec central vs 13 Dec local),
    // totaling 16 MiB of payload.
    let central_mtime: i64 = 1_765_324_800_000_000_000;
    let local_mtime: i64 = central_mtime + 3 * 86_400 * 1_000_000_000;
    let large_specs: &[(&str, usize, u8)] = &[
        ("frt/frt.sqlite", 8 * 1024 * 1024, 0x11),
        ("frt/frt-copy.pdf", 4 * 1024 * 1024, 0x22),
        ("frt/direct/trial/4a8cafe6.tgz", 4 * 1024 * 1024, 0x33),
    ];
    let mut orig_inos = Vec::new();
    for &(rel, size, seed) in large_specs {
        let mut bytes = vec![0u8; size];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 8)) as u8);
        }
        sandbox.tree(&central_shared).file(rel, &bytes);
        sandbox.tree(&central_shared).set_mtime_ns(rel, central_mtime);
        sandbox.tree(&shared_local).file(rel, &bytes);
        sandbox.tree(&shared_local).set_mtime_ns(rel, local_mtime);
        orig_inos.push((rel, fs::symlink_metadata(shared_local.join(rel)).unwrap().ino()));
    }

    // Plus one central-only file and one genuinely differing file in `shared`.
    let central_only_bytes = vec![0x44u8; 256 * 1024];
    sandbox
        .tree(&central_shared)
        .file("frt/central-only.bin", &central_only_bytes);
    let diff_central_bytes = vec![0x55u8; 256 * 1024];
    let diff_local_bytes = vec![0x66u8; 256 * 1024];
    sandbox
        .tree(&central_shared)
        .file("frt/diff.bin", &diff_central_bytes);
    sandbox
        .tree(&shared_local)
        .file("frt/diff.bin", &diff_local_bytes);

    // Plus two small local files in a second checkout `knowledge`.
    let log_bytes = b"restored december log\n";
    let hot_bytes = b"restored hot paths\n";
    sandbox
        .tree(&knowledge_local)
        .file("_archive/log/2026-12.md", log_bytes);
    sandbox
        .tree(&knowledge_local)
        .file("_librarian/hot-paths.md", hot_bytes);

    let master_cfg = MasterConfig {
        central_root: sandbox.central_root().to_string_lossy().into_owned(),
        listen_addr: "127.0.0.1:0".into(),
        transport: TransportKind::Tcp.into(),
        master_key_path: master_key.to_string_lossy().into_owned(),
        db_path: sandbox.master_db().to_string_lossy().into_owned(),
        log_level: "info".into(),
        watcher_debounce_ms: 200,
        rescan_interval_seconds: 5,
        status_interval_seconds: 1,
        max_checkouts_per_slave: 100,
        max_connections: 100,
        max_connection_attempts_per_minute: 60,
        control_socket: None,
        control_socket_mode: None,
        slaves: vec![SlaveAcl {
            id: "grok-bot-box".into(),
            public_keys: vec![slave_pub],
            allowed_prefixes: vec!["/shared".into(), "/knowledge".into()],
        }],
        tune: TuneSpec::default(),
    };
    let master_cfg_path = sandbox.master_config_path();
    write_toml(&master_cfg_path, &master_cfg.to_toml().unwrap());

    let master_log = sandbox.path().join("master.log");
    let slave_log = sandbox.path().join("slave.log");
    let mut master = KillOnDrop::new(spawn_logged(
        &["master", "--config", master_cfg_path.to_str().unwrap()],
        &master_log,
    ));
    let master_text = wait_log(
        master.inner(),
        &master_log,
        "listening on ",
        Duration::from_secs(15),
    );
    let master_addr = listen_addr(&master_text);

    let slave_cfg = SlaveConfig {
        slave_id: "grok-bot-box".into(),
        master_addr,
        transport: TransportKind::Tcp,
        slave_key_path: slave_key.to_string_lossy().into_owned(),
        master_public_keys: vec![master_pub],
        db_path: sandbox.slave_db("grok-bot-box").to_string_lossy().into_owned(),
        log_level: "info".into(),
        max_checkouts_per_slave: 100,
        watcher_debounce_ms: 200,
        rescan_interval_seconds: 5,
        status_interval_seconds: 1,
        control_socket: None,
        control_socket_mode: None,
        checkouts: vec![
            CheckoutConfig {
                id: "shared".into(),
                central: "/shared".into(),
                local: shared_local.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "knowledge".into(),
                central: "/knowledge".into(),
                local: knowledge_local.to_string_lossy().into_owned(),
            },
        ],
        tune: TuneSpec::default(),
    };
    let slave_cfg_path = sandbox.slave_root("grok-bot-box").join("slave.toml");
    write_toml(&slave_cfg_path, &slave_cfg.to_toml().unwrap());
    let mut slave = KillOnDrop::new(spawn_logged(
        &["slave", "--config", slave_cfg_path.to_str().unwrap()],
        &slave_log,
    ));

    let log_tails = || {
        format!(
            "--- master.log ---\n{}\n--- slave.log ---\n{}",
            fs::read_to_string(&master_log).unwrap_or_default(),
            fs::read_to_string(&slave_log).unwrap_or_default()
        )
    };

    wait_log(
        slave.inner(),
        &slave_log,
        "connected to ",
        Duration::from_secs(15),
    );

    // Wait for genuine central-only/differing files AND small knowledge uploads to sync.
    wait_bytes(
        &shared_local.join("frt/central-only.bin"),
        &central_only_bytes,
        Duration::from_secs(30),
        log_tails,
    );
    wait_bytes(
        &shared_local.join("frt/diff.bin"),
        &diff_central_bytes,
        Duration::from_secs(30),
        log_tails,
    );
    wait_bytes(
        &central_knowledge.join("_archive/log/2026-12.md"),
        log_bytes,
        Duration::from_secs(30),
        log_tails,
    );
    wait_bytes(
        &central_knowledge.join("_librarian/hot-paths.md"),
        hot_bytes,
        Duration::from_secs(30),
        log_tails,
    );

    // Wait for slave to settle into `health=idle` with zero pending transfers across rescans.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = fs::read_to_string(&slave_log).unwrap_or_default();
        if text
            .lines()
            .any(|l| l.contains("health=idle") && l.contains("pending=0 pending_pulls=0"))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "slave never settled into health=idle:\n{}",
            log_tails()
        );
        sleep(Duration::from_millis(100));
    }

    // All three identical large files must have had their mtime updated in place
    // (preserving original inode, proving zero bulk download or replacement).
    for (rel, orig_ino) in orig_inos {
        let md = fs::symlink_metadata(shared_local.join(rel)).unwrap();
        assert_eq!(
            md.ino(),
            orig_ino,
            "{rel} inode changed — was replaced instead of metadata updated in place\n{}",
            log_tails()
        );
        let got_mtime = md.mtime() * 1_000_000_000 + md.mtime_nsec();
        assert_eq!(
            got_mtime,
            central_mtime,
            "{rel} mtime did not update to central's timestamp\n{}",
            log_tails()
        );
    }

    // Verify total bytes downloaded by the slave is nowhere near the 16 MiB of identical files.
    let slave_text = fs::read_to_string(&slave_log).unwrap_or_default();
    let master_text = fs::read_to_string(&master_log).unwrap_or_default();
    let total_bytes_in: u64 = slave_text
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.split_once("bytes_in=")?;
            rest.split_whitespace().next()?.parse::<u64>().ok()
        })
        .sum();
    assert!(
        total_bytes_in < 2 * 1024 * 1024,
        "slave downloaded {total_bytes_in} bytes despite 16 MiB of byte-identical files:\n{}",
        log_tails()
    );
    assert!(
        !slave_text.contains("unknown_transfer") && !master_text.contains("unknown_transfer"),
        "unexpected unknown_transfer during cold start + aggressive rescans:\n{}",
        log_tails()
    );
    assert!(
        !slave_text.contains("session closed"),
        "unexpected session closed drop:\n{}",
        log_tails()
    );
    assert!(
        !slave_text
            .lines()
            .any(|l| l.contains("apply_fail=") && !l.contains("apply_fail=0")),
        "unexpected apply_fail spike:\n{}",
        log_tails()
    );

    // No leftover partial temp files in `.arborsync-tmp/`.
    let tmp_entries: Vec<_> = fs::read_dir(shared_local.join(".arborsync-tmp"))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        tmp_entries.is_empty(),
        "leftover .arborsync-tmp entries: {tmp_entries:?}\n{}",
        log_tails()
    );

    drop(slave);
    drop(master);
}
