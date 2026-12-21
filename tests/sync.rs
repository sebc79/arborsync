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
            ignore: Vec::new(),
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
                ignore: Vec::new(),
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
        ignore: Vec::new(),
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
                ignore: Vec::new(),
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

fn wait_absent(path: &Path, timeout: Duration, logs: impl Fn() -> String) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if fs::symlink_metadata(path).is_err() {
            return;
        }
        sleep(Duration::from_millis(50));
    }
    panic!(
        "timed out waiting for {} to disappear\n{}",
        path.display(),
        logs()
    );
}

fn run_offline_delete_non_resurrection(transport: TransportKind) {
    let mut pair = DaemonPair::start_with_transport(transport, |_| {}, |_| {});
    let local_file = pair.local.join("doomed.txt");
    let central_file = pair.central_root.join("src/doomed.txt");

    fs::write(&local_file, b"doomed-bytes").expect("write doomed.txt");
    wait_bytes(&central_file, b"doomed-bytes", Duration::from_secs(15), || {
        pair.log_tails()
    });
    // Give the slave a moment to receive TransferResult::Accepted and persist last_synced.
    sleep(Duration::from_millis(400));

    // Take the slave offline while master deletes the file.
    let _ = pair.slave.kill();
    let _ = pair.slave.wait();
    fs::remove_file(&central_file).expect("delete central doomed.txt");
    sleep(Duration::from_millis(600));

    // Bring the slave back online over the same transport and verify the delete holds.
    let slave_cfg_path = pair._sandbox.slave_root("dev-alice").join("slave.toml");
    let slave_log_2 = pair._sandbox.path().join("slave-reconnect.log");
    pair.slave = spawn_logged(
        &["slave", "--config", slave_cfg_path.to_str().expect("utf8")],
        &slave_log_2,
    );
    wait_log(
        &mut pair.slave,
        &slave_log_2,
        "connected to ",
        Duration::from_secs(10),
    );

    let logs = || {
        format!(
            "{}\nslave reconnect log:\n{}",
            pair.log_tails(),
            fs::read_to_string(&slave_log_2).unwrap_or_default()
        )
    };
    wait_absent(&local_file, Duration::from_secs(15), logs);
    assert!(
        fs::symlink_metadata(&central_file).is_err(),
        "offline slave resurrected deleted file on master\n{}",
        logs()
    );
    pair.kill_both();
}

#[test]
fn quic_master_delete_while_slave_offline_does_not_resurrect() {
    run_offline_delete_non_resurrection(TransportKind::Quic);
}

#[test]
fn tcp_master_delete_while_slave_offline_does_not_resurrect() {
    run_offline_delete_non_resurrection(TransportKind::Tcp);
}

#[cfg(target_os = "macos")]
const SIGSTOP: i32 = 17;
#[cfg(not(target_os = "macos"))]
const SIGSTOP: i32 = 19;
#[cfg(target_os = "macos")]
const SIGCONT: i32 = 19;
#[cfg(not(target_os = "macos"))]
const SIGCONT: i32 = 18;

fn signal_child(child: &Child, sig: i32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let rc = unsafe { kill(child.id() as i32, sig) };
    assert_eq!(rc, 0, "kill({}, {sig})", child.id());
}

fn status_json(config: &Path) -> serde_json::Value {
    let out = bin()
        .args(["status", "--config"])
        .arg(config)
        .arg("--json")
        .output()
        .expect("run status --json");
    assert!(
        out.status.success(),
        "status --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse status json")
}

fn wait_master_seq_gt(master_cfg: &Path, prev: u64, timeout: Duration) -> u64 {
    let start = Instant::now();
    loop {
        let seq = status_json(master_cfg)["master_seq"].as_u64().expect("master_seq");
        if seq > prev {
            return seq;
        }
        assert!(start.elapsed() < timeout, "timed out waiting for master_seq > {prev}");
        sleep(Duration::from_millis(50));
    }
}

fn sorted_keys(val: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = val.as_object().expect("json object").keys().cloned().collect();
    keys.sort();
    keys
}

#[test]
fn status_json_snapshot_and_human_output_for_master_and_slave() {
    let mut pair = DaemonPair::start();
    let master_cfg = pair._sandbox.master_config_path();
    let slave_cfg = pair._sandbox.slave_root("dev-alice").join("slave.toml");

    fs::write(pair.local.join("snap.txt"), b"snapshot-payload").unwrap();
    let sync = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .output()
        .expect("run sync --wait");
    assert_eq!(sync.status.code(), Some(0), "stderr={}\n{}", String::from_utf8_lossy(&sync.stderr), pair.log_tails());

    let slave_v = status_json(&slave_cfg);
    assert_eq!(
        sorted_keys(&slave_v),
        vec!["checkouts", "conflicts", "flow", "health", "last_error", "link", "queues", "recent_conflicts", "storage_failed"]
    );
    assert_eq!(slave_v["link"], "connected");
    assert!(slave_v["last_error"].is_null());
    assert_eq!(slave_v["conflicts"], 0);
    let ck = &slave_v["checkouts"][0];
    assert_eq!(
        sorted_keys(ck),
        vec![
            "catchup", "central_disk_full", "conflicts", "dirty", "disk_full", "held", "id",
            "in_flight_commits", "known_master_seq", "lag", "last_catchup_at",
            "pending_downloads", "recent_conflicts", "synced_seq", "tmp_bytes"
        ]
    );
    assert_eq!(ck["id"], "src");
    assert_eq!(ck["catchup"], "idle");
    assert_eq!(ck["lag"], 0);
    assert_eq!(ck["dirty"], 0);
    assert_eq!(ck["in_flight_commits"], 0);
    assert_eq!(ck["pending_downloads"], 0);
    assert_eq!(ck["tmp_bytes"], 0);
    assert_eq!(ck["held"], false);
    assert!(ck["synced_seq"].as_u64().unwrap() >= 1);
    assert_eq!(ck["known_master_seq"], ck["synced_seq"]);
    assert!(ck["last_catchup_at"].as_u64().is_some());

    let master_v = status_json(&master_cfg);
    assert_eq!(
        sorted_keys(&master_v),
        vec!["connected", "disk_full", "flow", "health", "last_error", "master_epoch", "master_seq", "queues", "slaves", "storage_failed"]
    );
    assert_eq!(master_v["connected"], 1);
    assert!(master_v["master_epoch"].as_u64().unwrap() > 0);
    let mseq = master_v["master_seq"].as_u64().unwrap();
    assert!(mseq >= 1);
    let peer = &master_v["slaves"][0];
    assert_eq!(
        sorted_keys(peer),
        vec!["checkouts", "connected", "flow", "health", "last_error", "queues", "slave_id"]
    );
    assert_eq!(peer["slave_id"], "dev-alice");
    assert_eq!(peer["connected"], true);
    let pck = &peer["checkouts"][0];
    assert_eq!(sorted_keys(pck), vec!["conflicts", "id", "lag", "synced_seq"]);
    assert_eq!(pck["id"], "src");
    assert_eq!(pck["synced_seq"], mseq);
    assert_eq!(pck["lag"], 0);
    assert_eq!(pck["conflicts"], 0);

    // Human-readable output renders from the same structs.
    let human_slave = bin().args(["status", "--config"]).arg(&slave_cfg).output().unwrap();
    assert!(human_slave.status.success());
    let hs = String::from_utf8_lossy(&human_slave.stdout);
    assert!(hs.contains("link=connected") && hs.contains("checkout=src") && hs.contains("held=false"), "{hs}");

    let human_master = bin().args(["status", "--config"]).arg(&master_cfg).output().unwrap();
    assert!(human_master.status.success());
    let hm = String::from_utf8_lossy(&human_master.stdout);
    assert!(hm.contains("master_seq=") && hm.contains("master_epoch=0x") && hm.contains("slave=dev-alice") && hm.contains("checkout=src"), "{hm}");

    pair.kill_both();
}

#[test]
fn sync_wait_acts_as_bidirectional_barrier_for_local_and_central_writes() {
    let mut pair = DaemonPair::start();
    let master_cfg = pair._sandbox.master_config_path();
    let slave_cfg = pair._sandbox.slave_root("dev-alice").join("slave.toml");

    // 1. Local write + explicit PATH argument: zero sleep, zero polling after exit 0.
    let local_p1 = pair.local.join("explicit.txt");
    fs::write(&local_p1, b"explicit-local").unwrap();
    let res = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .arg(&local_p1)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0), "stderr={}\n{}", String::from_utf8_lossy(&res.stderr), pair.log_tails());
    assert_eq!(fs::read(pair.central_root.join("src/explicit.txt")).unwrap(), b"explicit-local");

    // 2. Central write (indexed on master) + fresh local write + no-path `sync --wait`.
    let seq_before = status_json(&master_cfg)["master_seq"].as_u64().unwrap();
    fs::write(pair.central_root.join("src/from-central.txt"), b"central-payload").unwrap();
    wait_master_seq_gt(&master_cfg, seq_before, Duration::from_secs(10));

    fs::write(pair.local.join("from-local.txt"), b"local-payload").unwrap();
    let res = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0), "stderr={}\n{}", String::from_utf8_lossy(&res.stderr), pair.log_tails());
    assert_eq!(fs::read(pair.central_root.join("src/from-local.txt")).unwrap(), b"local-payload");
    assert_eq!(fs::read(pair.local.join("from-central.txt")).unwrap(), b"central-payload");

    // 3. Local delete observed immediately by no-path `sync --wait`.
    fs::remove_file(pair.local.join("from-local.txt")).unwrap();
    let res = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0), "stderr={}\n{}", String::from_utf8_lossy(&res.stderr), pair.log_tails());
    assert!(fs::symlink_metadata(pair.central_root.join("src/from-local.txt")).is_err());

    pair.kill_both();
}

#[test]
fn sync_wait_returns_2_while_disconnected() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    let slave_key = sandbox.slave_root("dev-alice").join("slave.key");
    let _ = keygen(&slave_key);
    let slave_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
            ignore: Vec::new(),
        }],
        vec!["hex:".to_string() + &"11".repeat(32)],
    );
    let slave_log = sandbox.path().join("slave-offline.log");
    let mut slave = KillOnDrop::new(spawn_logged(
        &["slave", "--config", slave_cfg.to_str().unwrap()],
        &slave_log,
    ));
    wait_log(slave.inner(), &slave_log, "slave dev-alice ready", Duration::from_secs(10));

    let res = bin()
        .args(["sync", "--wait", "--timeout", "10", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2), "stderr={}", String::from_utf8_lossy(&res.stderr));

    let st = status_json(&slave_cfg);
    assert!(matches!(st["link"].as_str(), Some("disconnected" | "reconnecting")), "{st}");
}

#[test]
fn sync_wait_returns_1_on_timeout_when_master_unreachable_mid_wait() {
    let mut pair = DaemonPair::start();
    let slave_cfg = pair._sandbox.slave_root("dev-alice").join("slave.toml");
    let warm = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(warm.status.code(), Some(0));

    signal_child(&pair.master, SIGSTOP);
    fs::write(pair.local.join("stalled.txt"), b"cannot-commit-while-paused").unwrap();
    let started = Instant::now();
    let res = bin()
        .args(["sync", "--wait", "--timeout", "2", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(res.status.code(), Some(1), "stderr={}\n{}", String::from_utf8_lossy(&res.stderr), pair.log_tails());
    assert!(elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(10), "elapsed={elapsed:?}");

    pair.kill_both();
}

#[test]
fn sync_wait_returns_3_when_held_by_drifted_safe_plan() {
    let mut pair = DaemonPair::start();
    let master_cfg = pair._sandbox.master_config_path();
    let slave_cfg = pair._sandbox.slave_root("dev-alice").join("slave.toml");

    // Stop slave, mutate central, capture a --safe plan, then drift central before normal start.
    let _ = pair.slave.kill();
    let _ = pair.slave.wait();

    let seq0 = status_json(&master_cfg)["master_seq"].as_u64().unwrap();
    fs::write(pair.central_root.join("src/drift.txt"), b"plan-v1").unwrap();
    let seq1 = wait_master_seq_gt(&master_cfg, seq0, Duration::from_secs(10));

    let safe_out = bin()
        .args(["slave", "--safe", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert!(safe_out.status.success(), "safe failed: {}", String::from_utf8_lossy(&safe_out.stderr));

    fs::write(pair.central_root.join("src/drift.txt"), b"plan-v2-drifted").unwrap();
    wait_master_seq_gt(&master_cfg, seq1, Duration::from_secs(10));

    let held_log = pair._sandbox.path().join("slave-held.log");
    pair.slave = spawn_logged(&["slave", "--config", slave_cfg.to_str().unwrap()], &held_log);
    wait_log(&mut pair.slave, &held_log, "staying held", Duration::from_secs(10));

    let res = bin()
        .args(["sync", "--wait", "--timeout", "5", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3), "stderr={}\n{}", String::from_utf8_lossy(&res.stderr), fs::read_to_string(&held_log).unwrap_or_default());

    let st = status_json(&slave_cfg);
    assert_eq!(st["checkouts"][0]["held"], true);
    pair.kill_both();
}

#[test]
fn sync_wait_returns_4_when_conflict_created_during_wait() {
    let mut pair = DaemonPair::start();
    let slave_cfg = pair._sandbox.slave_root("dev-alice").join("slave.toml");

    fs::write(pair.local.join("contested.txt"), b"base-v1").unwrap();
    let base = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .output()
        .unwrap();
    assert_eq!(base.status.code(), Some(0));

    // Pause master while both sides diverge (master gets 0-byte content so apply needs no NeedBlob).
    signal_child(&pair.master, SIGSTOP);
    fs::write(pair.local.join("contested.txt"), b"slave-conflict-v2").unwrap();
    fs::write(pair.central_root.join("src/contested.txt"), b"").unwrap();

    let wait_child = bin()
        .args(["sync", "--wait", "--timeout", "15", "--config"])
        .arg(&slave_cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sync --wait");

    // Let `sync --wait` record `conflicts_before = 0` and push Commit into the paused master's socket.
    sleep(Duration::from_millis(500));
    signal_child(&pair.master, SIGCONT);

    let out = wait_child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr={}\n{}",
        String::from_utf8_lossy(&out.stderr),
        pair.log_tails()
    );

    let st = status_json(&slave_cfg);
    assert_eq!(st["conflicts"], 1, "{st}");
    assert_eq!(st["checkouts"][0]["conflicts"], 1, "{st}");
    pair.kill_both();
}
