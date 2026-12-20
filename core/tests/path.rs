use std::path::Path;

use arborsync_core::hash::ContentHash;
use arborsync_core::path::{
    CanonicalPath, EntryName, EscapesRoot, HostPath, PathError, RESERVED_CONFLICTS, RESERVED_TMP,
    conflict_sidecar_path, host_to_canonical, is_reserved_root_entry, join_central,
    local_paths_overlap, local_to_canonical, resolve_existing_ancestor, strip_central,
};
use arborsync_core::test_support::p;

#[test]
fn root_central_matches_every_canonical_path() {
    assert!(p("/").covers(&p("/")));
    assert!(p("/").covers(&p("/src")));
    assert!(p("/").covers(&p("/src/foo.rs")));
}

#[test]
fn prefix_matches_self_and_descendants_not_siblings() {
    assert!(p("/src").covers(&p("/src")));
    assert!(p("/src").covers(&p("/src/foo.rs")));
    assert!(p("/src").covers(&p("/src/project1/file.txt")));
    assert!(!p("/src").covers(&p("/src2")));
    assert!(!p("/src").covers(&p("/docs")));
    assert!(!p("/src").covers(&p("/")));
}

#[test]
fn child_mapping_does_not_receive_parent_files() {
    assert!(!p("/src/project1/subdir").covers(&p("/src/project1/file.txt")));
}

#[test]
fn reserved_root_name_is_the_first_component() {
    assert!(p("/.arborsync-tmp").has_reserved_root_name());
    assert!(p("/.arborsync-tmp/scratch").has_reserved_root_name());
    assert!(p("/.arborsync-conflicts/lost").has_reserved_root_name());
    assert!(!p("/src").has_reserved_root_name());
    assert!(!p("/src/.arborsync-tmp").has_reserved_root_name());
}

#[test]
fn reserved_names_only_the_two_sidecar_dirs() {
    assert!(is_reserved_root_entry(RESERVED_TMP));
    assert!(is_reserved_root_entry(RESERVED_CONFLICTS));
    assert!(!is_reserved_root_entry(".arborsync-tmp-backup"));
    assert!(!is_reserved_root_entry("arborsync-tmp"));
    assert!(!is_reserved_root_entry(".git"));
}

#[test]
fn host_path_under_central_root_strips_the_root() {
    let canonical =
        host_to_canonical(Path::new("/central"), Path::new("/central/src/foo.rs")).unwrap();
    assert_eq!(canonical.as_str(), "/src/foo.rs");
}

#[test]
fn host_path_equal_to_root_is_hierarchy_root() {
    let canonical = host_to_canonical(Path::new("/central"), Path::new("/central")).unwrap();
    assert_eq!(canonical.as_str(), "/");
}

#[test]
fn slave_join_central_builds_logical_path() {
    assert_eq!(
        join_central(&p("/src"), "foo.rs").unwrap().as_str(),
        "/src/foo.rs"
    );
    assert_eq!(
        join_central(&p("/"), "src/foo.rs").unwrap().as_str(),
        "/src/foo.rs"
    );
    assert_eq!(join_central(&p("/src"), "").unwrap().as_str(), "/src");
}

#[test]
fn parse_rejects_dot_and_relative() {
    assert!(matches!(
        CanonicalPath::parse("src/foo"),
        Err(PathError::NotAbsolute(_))
    ));
    assert!(matches!(
        CanonicalPath::parse("/src/../etc"),
        Err(PathError::DotComponent(_))
    ));
    assert!(matches!(
        CanonicalPath::parse("/src/./foo"),
        Err(PathError::DotComponent(_))
    ));
    assert_eq!(
        CanonicalPath::parse("/src/foo").unwrap().as_str(),
        "/src/foo"
    );
    assert_eq!(CanonicalPath::parse("/").unwrap().as_str(), "/");
}

#[test]
fn parse_rejects_a_non_canonical_spelling_instead_of_rewriting_it() {
    assert_eq!(
        CanonicalPath::parse("//src").unwrap_err(),
        PathError::NonCanonical {
            value: "//src".into(),
            normalized: "/src".into(),
        }
    );
    assert_eq!(
        CanonicalPath::parse("/src/").unwrap_err(),
        PathError::NonCanonical {
            value: "/src/".into(),
            normalized: "/src".into(),
        }
    );
}

#[test]
fn entry_name_is_one_component() {
    assert_eq!(EntryName::parse("foo.rs").unwrap().as_str(), "foo.rs");
    assert_eq!(EntryName::parse("ζed").unwrap().as_str(), "ζed");
    for bad in ["", ".", "..", "a/b", "/"] {
        assert_eq!(
            EntryName::parse(bad).unwrap_err(),
            PathError::BadEntryName(bad.into()),
            "{bad}"
        );
    }
}

#[test]
fn host_path_outside_root_is_error() {
    assert_eq!(
        host_to_canonical(Path::new("/central"), Path::new("/other/foo")).unwrap_err(),
        PathError::EscapesRoot
    );
}

#[test]
fn local_overlap_is_parent_or_equal_not_string_prefix() {
    assert!(local_paths_overlap(
        Path::new("/opt/a"),
        Path::new("/opt/a")
    ));
    assert!(local_paths_overlap(
        Path::new("/opt/a"),
        Path::new("/opt/a/b")
    ));
    assert!(local_paths_overlap(
        Path::new("/opt/a/b"),
        Path::new("/opt/a")
    ));
    assert!(!local_paths_overlap(
        Path::new("/opt/a"),
        Path::new("/opt/ab")
    ));
}

#[test]
fn parent_stops_at_the_hierarchy_root() {
    assert_eq!(p("/src/a/b").parent(), Some(p("/src/a")));
    assert_eq!(p("/src").parent(), Some(p("/")));
    assert_eq!(p("/").parent(), None);
}

#[test]
fn ancestors_walk_root_ward_and_exclude_self() {
    assert_eq!(
        p("/src/a/b").ancestors().collect::<Vec<_>>(),
        vec![p("/src/a"), p("/src"), p("/")]
    );
    assert_eq!(p("/src").ancestors().collect::<Vec<_>>(), vec![p("/")]);
    assert_eq!(p("/").ancestors().collect::<Vec<_>>(), Vec::new());
}

#[test]
fn host_path_resolve_rejoins_and_refuses_symlinked_ancestors() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("link_dir")).unwrap();

    assert_eq!(
        HostPath::resolve(tmp.path(), &p("/")).unwrap().as_path(),
        tmp.path()
    );
    let leaf_sym = HostPath::resolve(tmp.path(), &p("/link_dir")).unwrap();
    assert_eq!(leaf_sym.as_path(), tmp.path().join("link_dir"));
    assert_eq!(
        host_to_canonical(tmp.path(), leaf_sym.as_path()).unwrap(),
        p("/link_dir")
    );
    assert_eq!(
        HostPath::resolve(tmp.path(), &p("/link_dir/secret.txt")).unwrap_err(),
        EscapesRoot
    );
    assert_eq!(
        HostPath::resolve(tmp.path(), &p("/link_dir/missing/leaf.txt")).unwrap_err(),
        EscapesRoot
    );
    assert_eq!(
        HostPath::resolve_in_checkout(tmp.path(), &p("/src"), &p("/docs/a")).unwrap_err(),
        EscapesRoot
    );
}

#[test]
fn strip_central_leaves_the_path_inside_local() {
    assert_eq!(strip_central(&p("/src"), &p("/src")).unwrap(), p("/"));
    assert_eq!(
        strip_central(&p("/src"), &p("/src/foo.rs")).unwrap(),
        p("/foo.rs")
    );
    assert_eq!(
        strip_central(&p("/"), &p("/src/foo.rs")).unwrap(),
        p("/src/foo.rs")
    );
    assert_eq!(
        strip_central(&p("/src"), &p("/docs/a")).unwrap_err(),
        PathError::EscapesRoot
    );
}

#[test]
fn local_to_canonical_rejoins_central() {
    assert_eq!(
        local_to_canonical(
            Path::new("/opt/src"),
            &p("/src"),
            Path::new("/opt/src/foo.rs")
        )
        .unwrap(),
        p("/src/foo.rs")
    );
    assert_eq!(
        local_to_canonical(
            Path::new("/backup"),
            &p("/"),
            Path::new("/backup/src/foo.rs")
        )
        .unwrap(),
        p("/src/foo.rs")
    );
}

#[test]
fn sidecar_uses_reserved_dir_and_hash_prefix() {
    let hash = ContentHash::from_bytes([0xab; 32]);
    let path = conflict_sidecar_path(Path::new("/opt/src"), &p("/src/foo.rs"), &hash);
    let text = path.to_string_lossy();
    assert!(text.contains("/.arborsync-conflicts/"));
    assert!(text.contains("src/foo.rs--abababababababab"));
    assert!(!text.contains("/opt/src/foo.rs--"));
}

#[test]
fn interior_nul_is_rejected_by_canonical_path_and_entry_name() {
    assert_eq!(CanonicalPath::parse("/src/a\0b"), Err(PathError::NullByte));
    assert_eq!(CanonicalPath::parse("/\0"), Err(PathError::NullByte));
    assert_eq!(
        EntryName::parse("a\0b"),
        Err(PathError::BadEntryName("a\0b".into()))
    );
    assert_eq!(
        EntryName::parse("\0"),
        Err(PathError::BadEntryName("\0".into()))
    );
}

#[test]
fn conflict_sidecar_path_truncates_long_utf8_filename_to_name_max() {
    let hash = ContentHash::from_bytes([0xcd; 32]);
    // 80 4-byte emoji characters = 320 bytes > 255 bytes; byte 237 falls mid-character.
    let long_utf8 = "🦀".repeat(80);
    let canonical = CanonicalPath::parse(&format!("/src/sub/{long_utf8}")).unwrap();
    let sidecar = conflict_sidecar_path(Path::new("/opt/src"), &canonical, &hash);
    let file_name = sidecar
        .file_name()
        .expect("file name")
        .to_str()
        .expect("valid UTF-8");
    assert!(
        file_name.len() <= 255,
        "filename len {} exceeds NAME_MAX",
        file_name.len()
    );
    assert!(file_name.ends_with("--cdcdcdcdcdcdcdcd"));
    assert_eq!(
        sidecar.parent().unwrap(),
        Path::new("/opt/src/.arborsync-conflicts/src/sub")
    );
}

#[test]
fn resolve_existing_ancestor_detects_overlap_across_symlinked_parent_for_missing_child() {
    let tmp = tempfile::tempdir().unwrap();
    let real_parent = tmp.path().join("real");
    let alias_parent = tmp.path().join("alias");
    std::fs::create_dir_all(&real_parent).unwrap();
    std::os::unix::fs::symlink(&real_parent, &alias_parent).unwrap();

    let via_real = resolve_existing_ancestor(&real_parent.join("missing/checkout")).unwrap();
    let via_alias = resolve_existing_ancestor(&alias_parent.join("missing/checkout")).unwrap();
    assert_eq!(via_real, via_alias);
    assert!(local_paths_overlap(&via_real, &via_alias));

    let sub_via_alias =
        resolve_existing_ancestor(&alias_parent.join("missing/checkout/sub")).unwrap();
    assert!(local_paths_overlap(&via_real, &sub_via_alias));
}

#[test]
fn nfc_normalization_and_case_folding_helpers() {
    use arborsync_core::path::{
        find_on_disk_case_collision, fold_case_nfc, host_to_canonical, is_case_insensitive_path,
        normalize_nfc,
    };

    let nfd = "cafe\u{0301}.txt";
    let nfc = "caf\u{00e9}.txt";
    assert_eq!(normalize_nfc(nfd).as_ref(), nfc);
    assert_eq!(normalize_nfc(nfc).as_ref(), nfc);
    assert_eq!(fold_case_nfc(nfd), fold_case_nfc(nfc));
    assert_eq!(fold_case_nfc("CAFE\u{0301}.txt"), fold_case_nfc(nfc));
    assert_eq!(fold_case_nfc("README"), fold_case_nfc("readme"));

    // Wire parsing rejects NFD and accepts NFC.
    assert!(matches!(
        CanonicalPath::parse(&format!("/{nfd}")),
        Err(PathError::NonCanonical { .. })
    ));
    assert_eq!(
        CanonicalPath::parse(&format!("/{nfc}")).unwrap().as_str(),
        format!("/{nfc}")
    );
    assert!(matches!(
        EntryName::parse(nfd),
        Err(PathError::NonCanonical { .. })
    ));
    assert_eq!(EntryName::parse(nfc).unwrap().as_str(), nfc);

    // host_to_canonical normalizes NFD disk names to NFC.
    let tmp = tempfile::tempdir().unwrap();
    let nfd_host = tmp.path().join(nfd);
    std::fs::write(&nfd_host, b"espresso").unwrap();
    let canon = host_to_canonical(tmp.path(), &nfd_host).unwrap();
    assert_eq!(canon.as_str(), format!("/{nfc}"));

    // HostPath::resolve preserves the existing on-disk spelling (NFD or NFC).
    let resolved = HostPath::resolve(tmp.path(), &canon).unwrap();
    assert!(resolved.as_path().exists());
    assert_eq!(std::fs::read(&resolved).unwrap(), b"espresso");

    // find_on_disk_case_collision detects README vs readme.
    std::fs::write(tmp.path().join("README"), b"docs").unwrap();
    assert_eq!(
        find_on_disk_case_collision(tmp.path(), &p("/README")).unwrap(),
        None
    );
    assert_eq!(
        find_on_disk_case_collision(tmp.path(), &p("/readme")).unwrap(),
        Some("README".into())
    );
    assert_eq!(
        find_on_disk_case_collision(tmp.path(), &p("/other.txt")).unwrap(),
        None
    );

    // On macOS, pathconf(_PC_CASE_SENSITIVE) matches the host filesystem.
    let detected = is_case_insensitive_path(tmp.path());
    #[cfg(not(target_os = "macos"))]
    assert!(!detected);
    #[cfg(target_os = "macos")]
    {
        // Calling on a non-existent child walks up to the existing temp dir.
        assert_eq!(is_case_insensitive_path(&tmp.path().join("does-not-exist")), detected);
    }
}
