use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("key file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("key file already exists: {path}")]
    AlreadyExists { path: PathBuf },
    #[error("key file {path} is not 32 raw bytes or hex: + 64 hex digits")]
    BadSecret { path: PathBuf },
    #[error("key file {path} mode is {mode:o}, want 600")]
    InsecureMode { path: PathBuf, mode: u32 },
    #[error("expected hex: followed by 64 hex digits")]
    BadPin,
}

pub fn public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    let keypair = Ed25519KeyPair::from_seed_unchecked(secret)
        .expect("32-byte Ed25519 seed is always valid");
    keypair
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 public key is 32 bytes")
}

pub fn format_hex_key(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(4 + 64);
    out.push_str("hex:");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_hex_key(s: &str) -> Result<[u8; 32], KeyError> {
    let hex = s.strip_prefix("hex:").ok_or(KeyError::BadPin)?;
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(KeyError::BadPin);
    }
    let raw = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = nibble(raw[i * 2]).ok_or(KeyError::BadPin)?;
        let lo = nibble(raw[i * 2 + 1]).ok_or(KeyError::BadPin)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const MAX_KEY_FILE_BYTES: u64 = 1024;

pub fn write_static_key(path: impl AsRef<Path>) -> Result<[u8; 32], KeyError> {
    let path = path.as_ref();
    let mut secret = [0u8; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| KeyError::Io {
            path: path.to_path_buf(),
            source: io::Error::other("system CSPRNG failed"),
        })?;
    let public = public_from_secret(&secret);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|source| {
        if source.kind() == ErrorKind::AlreadyExists {
            KeyError::AlreadyExists {
                path: path.to_path_buf(),
            }
        } else {
            KeyError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let write_res = file.write_all(&secret).and_then(|()| file.sync_all());
    if let Err(source) = write_res {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(KeyError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(public)
}

pub fn read_static_key(path: impl AsRef<Path>) -> Result<[u8; 32], KeyError> {
    let path = path.as_ref();
    let io_err = |source| KeyError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(io_err)?;
    let metadata = file.metadata().map_err(io_err)?;
    if !metadata.file_type().is_file() {
        return Err(io_err(io::Error::new(
            ErrorKind::InvalidInput,
            "key path is not a regular file",
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(KeyError::InsecureMode {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(KeyError::BadSecret {
            path: path.to_path_buf(),
        });
    }
    if let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(raw);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| KeyError::BadSecret {
        path: path.to_path_buf(),
    })?;
    parse_hex_key(text.trim()).map_err(|_| KeyError::BadSecret {
        path: path.to_path_buf(),
    })
}
