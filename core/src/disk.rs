use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Minimum free space kept on every target filesystem (64 MiB).
pub const DISK_RESERVE: u64 = 64 * 1024 * 1024;

pub fn is_out_of_space(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded)
        || matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

pub fn space_dir(path: &Path) -> PathBuf {
    if path.is_dir() { path.to_path_buf() } else { path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(path).to_path_buf() }
}

#[allow(clippy::unnecessary_cast)]
pub fn available_bytes(dir: &Path) -> io::Result<u64> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(free) = crate::test_support::io_faults::available_override(dir) {
        return Ok(free);
    }
    let mut probe = dir;
    while !probe.exists() {
        match probe.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(p) => probe = p,
            None => break,
        }
    }
    let c_dir = CString::new(probe.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_dir.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let block = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    Ok((st.f_bavail as u64).saturating_mul(block))
}

pub fn check_space(dir: &Path, needed: u64) -> io::Result<()> {
    if available_bytes(dir)? < needed.saturating_add(DISK_RESERVE) {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(())
}
