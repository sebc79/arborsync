use std::fs;

use arborsync_core::{
    KeyError, format_hex_key, parse_hex_key, public_from_secret, read_static_key, write_static_key,
};

const AB_HEX: &str = "hex:abababababababababababababababababababababababababababababababab";

#[test]
fn format_hex_key_is_hex_prefix_and_64_lowercase_ab() {
    assert_eq!(format_hex_key(&[0xab; 32]), AB_HEX);
}

#[test]
fn parse_hex_key_round_trips_the_ab_literal() {
    assert_eq!(parse_hex_key(AB_HEX).unwrap(), [0xab; 32]);
}

#[test]
fn parse_hex_key_accepts_uppercase() {
    assert_eq!(
        parse_hex_key("hex:ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB")
            .unwrap(),
        [0xab; 32]
    );
}

#[test]
fn parse_hex_key_missing_prefix_fails() {
    assert!(parse_hex_key(&"ab".repeat(32)).is_err());
}

#[test]
fn write_static_key_is_32_bytes_mode_0600_and_second_call_already_exists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");

    let public = write_static_key(&path).unwrap();
    let raw = fs::read(&path).unwrap();
    assert_eq!(raw.len(), 32);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert_eq!(parse_hex_key(&format_hex_key(&public)).unwrap(), public);
    assert_eq!(
        public_from_secret(&raw.as_slice().try_into().unwrap()),
        public
    );

    let err = write_static_key(&path).unwrap_err();
    assert!(matches!(err, KeyError::AlreadyExists { .. }));
}

#[test]
fn read_static_key_accepts_raw_bytes_and_hex_form() {
    let dir = tempfile::tempdir().unwrap();
    let raw_path = dir.path().join("raw.key");
    write_static_key(&raw_path).unwrap();
    let secret = read_static_key(&raw_path).unwrap();
    let raw: [u8; 32] = fs::read(&raw_path).unwrap().try_into().unwrap();
    assert_eq!(secret, raw);

    let hex_path = dir.path().join("hex.key");
    fs::write(&hex_path, format_hex_key(&secret)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hex_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(read_static_key(&hex_path).unwrap(), secret);
}

#[test]
fn read_static_key_rejects_a_file_that_is_not_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("k");
    write_static_key(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_static_key(&path).unwrap_err();
        assert!(matches!(err, KeyError::InsecureMode { mode: 0o644, .. }));
    }
}

#[test]
fn read_static_key_rejects_symlink_fifo_and_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let real_key = dir.path().join("real.key");
    write_static_key(&real_key).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real_key, &link).unwrap();
        let err = read_static_key(&link).unwrap_err();
        assert!(
            matches!(err, KeyError::Io { ref source, .. } if source.raw_os_error() == Some(libc::ELOOP)),
            "expected ELOOP on symlink key, got {err:?}"
        );

        let fifo = dir.path().join("fifo.key");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(&fifo, fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_static_key(&fifo).unwrap_err();
        assert!(
            matches!(err, KeyError::Io { ref source, .. } if source.kind() == std::io::ErrorKind::InvalidInput),
            "expected InvalidInput on FIFO key without blocking, got {err:?}"
        );

        let huge = dir.path().join("huge.key");
        fs::write(&huge, vec![b'a'; 4096]).unwrap();
        fs::set_permissions(&huge, fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_static_key(&huge).unwrap_err();
        assert!(
            matches!(err, KeyError::BadSecret { .. }),
            "expected BadSecret on oversized key file, got {err:?}"
        );
    }
}
