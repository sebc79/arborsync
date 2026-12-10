use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;

use crate::config::is_slave_id;
use crate::protocol::{
    FrameError, MAX_CONTROL_FRAME, ProtocolMessage, decode_control_payload, encode_control,
    frame_payload, split_frame,
};
use crate::status::{Flow, Health, Queues, classify};

const REPORT_PERIOD: Duration = Duration::from_secs(5);
const PEER_ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PEER_CLIENTS: usize = 32;

pub fn report_period() -> Duration {
    REPORT_PERIOD
}

const PEER_MAGIC: &[u8] = b"asp1";
const VIEW_MAGIC: &[u8] = b"aspv";
const TAG_DIRECTORY: u8 = 1;
const TAG_REPORT: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerName(String);

impl PeerName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        is_slave_id(raw).then(|| Self(raw.to_string()))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Presence {
    Connected,
    #[default]
    Disconnected,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pace {
    #[default]
    Idle,
    Busy,
    Stuck,
}

impl Pace {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Busy => "busy",
            Self::Stuck => "stuck",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QueueDepth(u32);

impl QueueDepth {
    pub fn get(self) -> u32 {
        self.0
    }

    pub(crate) fn from_units(units: usize) -> Self {
        Self(u32::try_from(units).unwrap_or(u32::MAX))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSync {
    pub name: PeerName,
    pub presence: Presence,
    pub pace: Pace,
    pub depth: QueueDepth,
    pub fresh: bool,
}

/// `Waiting` means this link has no directory yet.
/// `Current` with an empty vec means the directory arrived and named nobody else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerView {
    Waiting,
    Current(Vec<PeerSync>),
}

impl PeerView {
    pub fn get(&self, name: &str) -> Option<&PeerSync> {
        let PeerView::Current(peers) = self else {
            return None;
        };
        peers.iter().find(|peer| peer.name.as_str() == name)
    }

    fn names_valid(&self) -> bool {
        match self {
            Self::Waiting => true,
            Self::Current(peers) => peers.iter().all(|peer| is_slave_id(peer.name.as_str())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionFrame {
    File(ProtocolMessage),
    Directory(PeerView),
    Report {
        seq: u64,
        pace: Pace,
        depth: QueueDepth,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error("peer socket io: {0}")]
    Io(#[from] std::io::Error),
    #[error("peer socket closed before a full snapshot")]
    Closed,
    #[error("peer socket snapshot was malformed")]
    BadFrame,
}

pub fn query_peers(socket: &Path) -> Result<PeerView, PeerError> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(PEER_READ_TIMEOUT))?;
    let mut len_buf = [0u8; 4];
    read_exact(&mut stream, &mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME || len < VIEW_MAGIC.len() {
        return Err(PeerError::BadFrame);
    }
    let mut payload = vec![0u8; len];
    read_exact(&mut stream, &mut payload)?;
    let body = payload.strip_prefix(VIEW_MAGIC).ok_or(PeerError::BadFrame)?;
    decode_view(body).ok_or(PeerError::BadFrame)
}

fn read_exact(stream: &mut UnixStream, buf: &mut [u8]) -> Result<(), PeerError> {
    match stream.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(PeerError::Closed),
        Err(err) => Err(PeerError::Io(err)),
    }
}

pub(crate) fn bind_unix_socket_with_mode(
    socket: &Path,
    mode: u32,
) -> io::Result<std::os::unix::net::UnixListener> {
    if let Ok(meta) = fs::symlink_metadata(socket) {
        if !meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", socket.display()),
            ));
        }
    }
    let parent = match socket.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp_dir = tempfile::Builder::new().prefix(".ps").tempdir_in(parent)?;
    let tmp_sock = tmp_dir.path().join("s");
    match std::os::unix::net::UnixListener::bind(&tmp_sock) {
        Ok(listener) => {
            fs::set_permissions(&tmp_sock, fs::Permissions::from_mode(mode))?;
            fs::rename(&tmp_sock, socket)?;
            Ok(listener)
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => {
            if let Ok(meta) = fs::symlink_metadata(socket) {
                if meta.file_type().is_socket() {
                    fs::remove_file(socket)?;
                }
            }
            let listener = std::os::unix::net::UnixListener::bind(socket)?;
            fs::set_permissions(socket, fs::Permissions::from_mode(mode))?;
            Ok(listener)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn serve_peers(
    socket: PathBuf,
    mode: u32,
    rx: tokio::sync::watch::Receiver<PeerView>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    let listener = bind_unix_socket_with_mode(&socket, mode & 0o777)?;
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let client_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_PEER_CLIENTS));
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let Ok(permit) = client_sem.clone().try_acquire_owned() else {
                        log::warn!("peer socket client limit reached; dropping connection");
                        continue;
                    };
                    let view = rx.borrow().clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(bytes) = encode_snapshot(&view) {
                            if tokio::time::timeout(PEER_WRITE_TIMEOUT, stream.write_all(&bytes))
                                .await
                                .is_err()
                            {
                                log::warn!("peer socket write timed out");
                            }
                        }
                    });
                }
                Err(err) => {
                    log::warn!("peer socket accept: {err}");
                    tokio::time::sleep(PEER_ACCEPT_BACKOFF).await;
                }
            }
        }
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SelfReport {
    pub seq: u64,
    pub pace: Pace,
    pub depth: QueueDepth,
}

pub(crate) fn self_report(seq: u64, flow: &Flow, queues: &Queues, error_count: u64) -> SelfReport {
    let pace = match classify(flow, queues, error_count) {
        Health::Idle => Pace::Idle,
        Health::Busy => Pace::Busy,
        Health::Stuck | Health::Failed => Pace::Stuck,
    };
    SelfReport {
        seq,
        pace,
        depth: queue_depth(queues),
    }
}

pub(crate) fn queue_depth(queues: &Queues) -> QueueDepth {
    let units = queues
        .pending
        .saturating_add(queues.pending_pulls)
        .saturating_add(queues.pending_renames)
        .saturating_add(queues.parked)
        .saturating_add(queues.sending)
        .saturating_add(queues.work);
    QueueDepth::from_units(units)
}

#[derive(Default)]
struct Card {
    presence: Presence,
    reported: Pace,
    depth: QueueDepth,
    generation: u64,
    last_seq: u64,
    accept_restart: bool,
    heard_at: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct PeerBoard {
    cards: BTreeMap<PeerName, Card>,
}

impl PeerBoard {
    pub(crate) fn sync_acl(&mut self, ids: &[PeerName]) {
        self.cards.retain(|id, _| ids.contains(id));
        for id in ids {
            self.cards.entry(id.clone()).or_default();
        }
    }

    pub(crate) fn note_session(&mut self, id: &PeerName, generation: u64, _now: Instant) {
        let Some(card) = self.cards.get_mut(id) else {
            return;
        };
        card.presence = Presence::Connected;
        card.generation = generation;
        card.accept_restart = true;
    }

    pub(crate) fn note_disconnect(&mut self, id: &PeerName) {
        let Some(card) = self.cards.get_mut(id) else {
            return;
        };
        card.presence = Presence::Disconnected;
        card.generation = 0;
        card.accept_restart = false;
    }

    pub(crate) fn observe_report(
        &mut self,
        id: &PeerName,
        generation: u64,
        report: SelfReport,
        now: Instant,
    ) -> bool {
        let Some(card) = self.cards.get_mut(id) else {
            return false;
        };
        if generation == 0 || card.generation != generation {
            return false;
        }
        if !card.accept_restart && report.seq <= card.last_seq {
            return false;
        }
        let before = snapshot(id, card, now);
        card.accept_restart = false;
        card.reported = report.pace;
        card.depth = report.depth;
        card.last_seq = report.seq;
        card.heard_at = Some(now);
        snapshot(id, card, now) != before
    }

    pub(crate) fn views(&self, now: Instant) -> BTreeMap<PeerName, PeerView> {
        self.cards
            .keys()
            .map(|name| {
                let peers = self
                    .cards
                    .iter()
                    .filter(|(id, _)| *id != name)
                    .map(|(id, card)| snapshot(id, card, now))
                    .collect();
                (name.clone(), PeerView::Current(peers))
            })
            .collect()
    }
}

fn snapshot(name: &PeerName, card: &Card, now: Instant) -> PeerSync {
    PeerSync {
        name: name.clone(),
        presence: card.presence,
        pace: card.reported,
        depth: card.depth,
        fresh: card.presence == Presence::Connected
            && card
                .heard_at
                .is_some_and(|heard| now.saturating_duration_since(heard) < REPORT_PERIOD * 3),
    }
}

pub(crate) fn encode_session(frame: &SessionFrame) -> Result<Vec<u8>, FrameError> {
    match frame {
        SessionFrame::File(msg) => encode_control(msg),
        SessionFrame::Directory(view) => peer_frame(TAG_DIRECTORY, view),
        SessionFrame::Report { seq, pace, depth } => peer_frame(
            TAG_REPORT,
            &SelfReport {
                seq: *seq,
                pace: *pace,
                depth: *depth,
            },
        ),
    }
}

pub(crate) fn decode_session(buf: &[u8]) -> Result<SessionFrame, FrameError> {
    let (payload, _) = split_frame(buf)?;
    if let Some(body) = payload.strip_prefix(PEER_MAGIC) {
        return decode_peer(body).ok_or(FrameError::BadPeer);
    }
    decode_control_payload(payload).map(SessionFrame::File)
}

fn encode_snapshot(view: &PeerView) -> Result<Vec<u8>, FrameError> {
    let mut payload = VIEW_MAGIC.to_vec();
    payload.extend(encode_bincode(view)?);
    frame_payload(&payload)
}

fn peer_frame<T: Serialize>(tag: u8, body: &T) -> Result<Vec<u8>, FrameError> {
    let mut payload = Vec::with_capacity(PEER_MAGIC.len() + 1);
    payload.extend_from_slice(PEER_MAGIC);
    payload.push(tag);
    payload.extend(encode_bincode(body)?);
    frame_payload(&payload)
}

fn encode_bincode<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|err| FrameError::Bincode(err.to_string()))
}

fn decode_exact<T: for<'de> Deserialize<'de>>(buf: &[u8]) -> Option<T> {
    let (value, len): (T, usize) =
        bincode::serde::decode_from_slice(buf, bincode::config::standard()).ok()?;
    (len == buf.len()).then_some(value)
}

fn decode_view(buf: &[u8]) -> Option<PeerView> {
    let view: PeerView = decode_exact(buf)?;
    view.names_valid().then_some(view)
}

fn decode_peer(body: &[u8]) -> Option<SessionFrame> {
    let (tag, rest) = body.split_first()?;
    match *tag {
        TAG_DIRECTORY => decode_view(rest).map(SessionFrame::Directory),
        TAG_REPORT => decode_exact::<SelfReport>(rest).map(|r| SessionFrame::Report {
            seq: r.seq,
            pace: r.pace,
            depth: r.depth,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn name(raw: &str) -> PeerName {
        PeerName::parse(raw).unwrap()
    }

    fn depth(units: u32) -> QueueDepth {
        QueueDepth::from_units(units as usize)
    }

    fn report(seq: u64, pace: Pace, units: u32) -> SelfReport {
        SelfReport {
            seq,
            pace,
            depth: depth(units),
        }
    }

    #[test]
    fn queue_depth_sums_slave_work_and_ignores_the_master_outbox() {
        let queues = Queues {
            pending: 1,
            pending_pulls: 0,
            pending_renames: 0,
            parked: 2,
            sending: 3,
            work: 4,
            outbox: 9,
            writable: false,
            fanout_dropped: 8,
        };
        assert_eq!(queue_depth(&queues).get(), 10);
    }

    #[test]
    fn failed_health_reports_as_stuck() {
        let report = self_report(1, &Flow::default(), &Queues::default(), 1);
        assert_eq!(report.pace, Pace::Stuck);
        assert_eq!(report.depth.get(), 0);
    }

    #[test]
    fn board_publish_disconnect_replace_and_stale_fresh() {
        let mut board = PeerBoard::default();
        let alice = name("dev-alice");
        let backup = name("backup-1");
        board.sync_acl(&[alice.clone(), backup.clone()]);
        let t0 = Instant::now();

        let alone = board.views(t0).remove(&alice).unwrap();
        let backup_card = alone.get("backup-1").unwrap();
        assert_eq!(backup_card.presence, Presence::Disconnected);
        assert_eq!(backup_card.pace, Pace::Idle);
        assert_eq!(backup_card.depth.get(), 0);
        assert!(!backup_card.fresh);
        assert!(alone.get("dev-alice").is_none());
        assert!(alone.get("carol").is_none());

        board.note_session(&alice, 1, t0);
        assert!(board.observe_report(&alice, 1, report(5, Pace::Busy, 4), t0));
        let published = board.views(t0).remove(&backup).unwrap();
        let alice_card = published.get("dev-alice").unwrap();
        assert_eq!(
            alice_card,
            &PeerSync {
                name: alice.clone(),
                presence: Presence::Connected,
                pace: Pace::Busy,
                depth: depth(4),
                fresh: true,
            }
        );
        assert!(published.get("backup-1").is_none());

        assert!(!board.observe_report(&alice, 1, report(5, Pace::Idle, 0), t0));
        assert_eq!(
            board
                .views(t0)
                .remove(&backup)
                .unwrap()
                .get("dev-alice")
                .unwrap()
                .pace,
            Pace::Busy
        );

        assert!(!board.observe_report(&alice, 1, report(4, Pace::Idle, 1), t0));
        board.note_session(&alice, 2, t0);
        assert!(!board.observe_report(&alice, 1, report(9, Pace::Idle, 1), t0));
        assert!(board.observe_report(&alice, 2, report(1, Pace::Idle, 0), t0));
        let replaced = board.views(t0).remove(&backup).unwrap();
        assert_eq!(replaced.get("dev-alice").unwrap().pace, Pace::Idle);
        assert_eq!(replaced.get("dev-alice").unwrap().depth.get(), 0);

        board.note_session(&alice, 3, t0);
        assert!(board.observe_report(&alice, 3, report(1, Pace::Busy, 3), t0));
        let stale = board
            .views(t0 + Duration::from_secs(15))
            .remove(&backup)
            .unwrap();
        let stale_alice = stale.get("dev-alice").unwrap();
        assert_eq!(stale_alice.pace, Pace::Busy);
        assert_eq!(stale_alice.depth.get(), 3);
        assert!(!stale_alice.fresh);
        let still = board
            .views(t0 + Duration::from_secs(14))
            .remove(&backup)
            .unwrap();
        assert!(still.get("dev-alice").unwrap().fresh);
        assert_eq!(still.get("dev-alice").unwrap().pace, Pace::Busy);

        board.note_disconnect(&alice);
        let gone = board.views(t0).remove(&backup).unwrap();
        let disconnected = gone.get("dev-alice").unwrap();
        assert_eq!(disconnected.presence, Presence::Disconnected);
        assert_eq!(disconnected.pace, Pace::Busy);
        assert_eq!(disconnected.depth.get(), 3);
        assert!(!disconnected.fresh);

        board.sync_acl(&[backup.clone()]);
        assert!(
            board
                .views(t0)
                .remove(&backup)
                .unwrap()
                .get("dev-alice")
                .is_none()
        );
    }

    #[test]
    fn one_slave_directory_is_empty_current() {
        let mut board = PeerBoard::default();
        let alice = name("dev-alice");
        board.sync_acl(&[alice.clone()]);
        assert_eq!(
            board.views(Instant::now()).remove(&alice).unwrap(),
            PeerView::Current(Vec::new())
        );
    }

    #[test]
    fn bad_asp1_is_bad_peer_and_a_bad_file_frame_is_not() {
        let mut payload = b"asp1".to_vec();
        payload.push(9);
        let frame = frame_payload(&payload).unwrap();
        assert_eq!(decode_session(&frame), Err(FrameError::BadPeer));

        let file = frame_payload(b"nope").unwrap();
        assert!(matches!(
            decode_session(&file),
            Err(err) if err != FrameError::BadPeer
        ));
    }

    #[test]
    fn directory_and_report_roundtrip_apart_from_file_frames() {
        let view = PeerView::Current(vec![PeerSync {
            name: name("backup-1"),
            presence: Presence::Disconnected,
            pace: Pace::Idle,
            depth: depth(0),
            fresh: false,
        }]);
        let encoded = encode_session(&SessionFrame::Directory(view.clone())).unwrap();
        assert_eq!(decode_session(&encoded), Ok(SessionFrame::Directory(view)));

        let report_frame = SessionFrame::Report {
            seq: 4,
            pace: Pace::Busy,
            depth: depth(7),
        };
        let encoded = encode_session(&report_frame).unwrap();
        assert_eq!(decode_session(&encoded), Ok(report_frame));

        let msg = ProtocolMessage::Disconnect {
            reason: "bye".into(),
        };
        let encoded = encode_control(&msg).unwrap();
        assert_eq!(decode_session(&encoded), Ok(SessionFrame::File(msg)));
    }

    #[tokio::test]
    async fn query_peers_on_a_real_socket_returns_a_literal_view() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("peers.sock");
        let view = PeerView::Current(vec![PeerSync {
            name: name("backup-1"),
            presence: Presence::Disconnected,
            pace: Pace::Idle,
            depth: depth(0),
            fresh: false,
        }]);
        let (tx, rx) = tokio::sync::watch::channel(PeerView::Waiting);
        let serve = serve_peers(sock.clone(), 0o660, rx).unwrap();
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let waiting = tokio::task::spawn_blocking({
            let sock = sock.clone();
            move || query_peers(&sock)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(waiting, PeerView::Waiting);
        tx.send(view.clone()).unwrap();
        let current = tokio::task::spawn_blocking(move || query_peers(&sock))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current, view);
        drop(tx);
        serve.abort();
    }

    #[test]
    fn bind_unix_socket_sets_mode_replaces_stale_socket_and_refuses_non_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("peers.sock");

        let listener = bind_unix_socket_with_mode(&sock, 0o600).unwrap();
        let meta = fs::symlink_metadata(&sock).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        // Temporary bind directory must be cleaned up immediately.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("peers.sock")]);
        drop(listener);

        // Stale socket is atomically replaced with new mode.
        let listener2 = bind_unix_socket_with_mode(&sock, 0o640).unwrap();
        let meta2 = fs::symlink_metadata(&sock).unwrap();
        assert!(meta2.file_type().is_socket());
        assert_eq!(meta2.permissions().mode() & 0o777, 0o640);
        drop(listener2);

        // Existing regular file is refused, never clobbered.
        let reg = dir.path().join("regular.txt");
        fs::write(&reg, b"keep").unwrap();
        assert_eq!(
            bind_unix_socket_with_mode(&reg, 0o600).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&reg).unwrap(), b"keep");

        // Existing symlink is refused, never followed or clobbered.
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert_eq!(
            bind_unix_socket_with_mode(&link, 0o600).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    }
}
