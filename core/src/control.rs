use std::future::Future;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::hash::{ContentHash, DirNode, FileNode};
use crate::meta::FileMetadata;
use crate::path::CanonicalPath;
use crate::recovery::{
    AbortPolicy, MasterRecoveryView, SlaveCheckoutRecoveryView, SourceRecovery,
};
use crate::storage::{CheckoutId, RedbStorage, RedbStoreError};

const CONTROL_MAGIC: &[u8; 4] = b"asc1";
const MAX_CONTROL_PAYLOAD: usize = 8 * 1024 * 1024;
const MAX_CONTROL_CLIENTS: usize = 32;
const SERVER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(200);

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("control frame malformed")]
    BadFrame,
    #[error("control socket closed before response")]
    Closed,
}

impl ControlError {
    /// True when the daemon is not running (socket missing or connection refused).
    pub fn is_offline(&self) -> bool {
        match self {
            Self::Io(err) => matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ),
            Self::BadFrame | Self::Closed => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathIndexSnapshot {
    pub indexed: Option<FileMetadata>,
    pub dir_node: Option<DirNode>,
    pub last_synced: Option<FileNode>,
    pub last_content: Option<ContentHash>,
}

impl PathIndexSnapshot {
    /// Read a consistent MVCC snapshot of `path` from `store` inside a single read transaction.
    pub fn read(
        store: &RedbStorage,
        checkout: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Self, RedbStoreError> {
        let read_txn = store.begin_read()?;
        let indexed = read_txn.get_meta(checkout, path)?;
        let dir_node = read_txn.get_dir_node(checkout, path)?;
        let last_row = read_txn.get_last_synced_row(checkout, path)?;
        Ok(Self {
            indexed,
            dir_node,
            last_synced: last_row.as_ref().map(|row| row.node),
            last_content: last_row.and_then(|row| row.content_hash),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MasterControlReq {
    StartRecovery {
        prefix: CanonicalPath,
        source_slave: String,
        source_checkout: String,
        token: Option<String>,
        replace: bool,
    },
    AbortRecovery {
        prefix: CanonicalPath,
        policy: AbortPolicy,
    },
    RecoveryStatus,
    PathDump {
        path: CanonicalPath,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MasterControlResp {
    Started {
        view: MasterRecoveryView,
        source_already_armed: bool,
    },
    Aborted(String),
    Status(Vec<MasterRecoveryView>),
    PathDump(PathIndexSnapshot),
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SlaveControlReq {
    ArmPush {
        checkout_id: String,
        prefix: Option<CanonicalPath>,
        token: Option<String>,
    },
    CancelPush {
        checkout_id: String,
    },
    AdoptCentral {
        checkout_id: String,
        prefix: Option<CanonicalPath>,
        sidecar: bool,
    },
    RecoveryStatus,
    PathDump {
        checkout_id: String,
        path: CanonicalPath,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SlaveControlResp {
    Armed(SourceRecovery),
    Cancelled(bool),
    Adopted(usize),
    Status(Vec<SlaveCheckoutRecoveryView>),
    PathDump(PathIndexSnapshot),
    Error(String),
}

fn bincode_cfg() -> impl bincode::config::Config {
    bincode::config::standard()
        .with_fixed_int_encoding()
        .with_limit::<MAX_CONTROL_PAYLOAD>()
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ControlError> {
    let body = bincode::serde::encode_to_vec(value, bincode_cfg())
        .map_err(|_| ControlError::BadFrame)?;
    let total = CONTROL_MAGIC.len() + body.len();
    if total > MAX_CONTROL_PAYLOAD {
        return Err(ControlError::BadFrame);
    }
    let mut out = Vec::with_capacity(4 + total);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(CONTROL_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, ControlError> {
    let body = payload
        .strip_prefix(CONTROL_MAGIC)
        .ok_or(ControlError::BadFrame)?;
    let (value, used) = bincode::serde::decode_from_slice(body, bincode_cfg())
        .map_err(|_| ControlError::BadFrame)?;
    if used != body.len() {
        return Err(ControlError::BadFrame);
    }
    Ok(value)
}

fn send_sync<Req: Serialize, Resp: DeserializeOwned>(
    socket: &Path,
    req: &Req,
    timeout: Duration,
) -> Result<Resp, ControlError> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let frame = encode_frame(req)?;
    stream.write_all(&frame)?;
    stream.flush()?;

    let mut len_buf = [0u8; 4];
    read_exact_sync(&mut stream, &mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_PAYLOAD || len < CONTROL_MAGIC.len() {
        return Err(ControlError::BadFrame);
    }
    let mut payload = vec![0u8; len];
    read_exact_sync(&mut stream, &mut payload)?;
    decode_payload(&payload)
}

fn read_exact_sync(stream: &mut UnixStream, buf: &mut [u8]) -> Result<(), ControlError> {
    match stream.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(ControlError::Closed),
        Err(err) => Err(ControlError::Io(err)),
    }
}

pub fn send_master_control(
    socket: &Path,
    req: &MasterControlReq,
    timeout: Duration,
) -> Result<MasterControlResp, ControlError> {
    send_sync(socket, req, timeout)
}

pub fn send_slave_control(
    socket: &Path,
    req: &SlaveControlReq,
    timeout: Duration,
) -> Result<SlaveControlResp, ControlError> {
    send_sync(socket, req, timeout)
}

/// Listen on `socket` with `mode` permissions and serve framed bincode
/// request/response calls asynchronously.
pub fn serve_control<Req, Resp, F, Fut>(
    socket: PathBuf,
    mode: u32,
    handler: F,
) -> io::Result<tokio::task::JoinHandle<()>>
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
    F: Fn(Req) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Resp> + Send + 'static,
{
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let listener = bind_unix_socket_with_mode(&socket, mode & 0o777)?;
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let client_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CLIENTS));
    let handler = Arc::new(handler);
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let Ok(permit) = client_sem.clone().try_acquire_owned() else {
                        log::warn!("control socket client limit reached; dropping connection");
                        continue;
                    };
                    let handler = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let req = match read_req_async::<Req>(&mut stream).await {
                            Ok(req) => req,
                            Err(err) => {
                                log::warn!("control socket read: {err}");
                                return;
                            }
                        };
                        let resp = handler(req).await;
                        match encode_frame(&resp) {
                            Ok(bytes) => {
                                if tokio::time::timeout(
                                    SERVER_WRITE_TIMEOUT,
                                    stream.write_all(&bytes),
                                )
                                .await
                                .is_err()
                                {
                                    log::warn!("control socket write timed out");
                                }
                            }
                            Err(err) => log::warn!("control socket encode: {err}"),
                        }
                    });
                }
                Err(err) => {
                    log::warn!("control socket accept: {err}");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }))
}

async fn read_req_async<Req: DeserializeOwned>(
    stream: &mut tokio::net::UnixStream,
) -> Result<Req, ControlError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(SERVER_READ_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| ControlError::Closed)?
        .map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                ControlError::Closed
            } else {
                ControlError::Io(err)
            }
        })?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_PAYLOAD || len < CONTROL_MAGIC.len() {
        return Err(ControlError::BadFrame);
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(SERVER_READ_TIMEOUT, stream.read_exact(&mut payload))
        .await
        .map_err(|_| ControlError::Closed)?
        .map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                ControlError::Closed
            } else {
                ControlError::Io(err)
            }
        })?;
    decode_payload(&payload)
}

fn bind_unix_socket_with_mode(socket: &Path, mode: u32) -> io::Result<StdUnixListener> {
    let parent = socket.parent().unwrap_or_else(|| Path::new("."));
    let name = socket
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("control.sock");
    let pid = std::process::id();
    let seq = SOCKET_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = parent.join(format!(".{name}.tmp-{pid}-{seq}"));
    let _ = std::fs::remove_file(&temp);
    let listener = StdUnixListener::bind(&temp)?;
    if let Err(err) = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode)) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&temp, socket) {
        let _ = std::fs::remove_file(&temp);
        return Err(err);
    }
    Ok(listener)
}

static SOCKET_TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
