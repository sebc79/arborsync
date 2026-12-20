use std::path::{Path, PathBuf};

use crate::path::CanonicalPath;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalEvent {
    Changed(CanonicalPath),
    Metadata(CanonicalPath),
    Removed(CanonicalPath),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchKind {
    Create,
    Write,
    Metadata,
    Remove,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchEvent {
    pub path: PathBuf,
    pub kind: WatchKind,
}

pub fn to_local_events(
    events: impl IntoIterator<Item = WatchEvent>,
    mut to_canonical: impl FnMut(&Path) -> Option<CanonicalPath>,
) -> Vec<LocalEvent> {
    let mut out = Vec::new();
    for event in events {
        let Some(path) = to_canonical(&event.path) else {
            continue;
        };
        out.push(match event.kind {
            WatchKind::Create | WatchKind::Write => LocalEvent::Changed(path),
            WatchKind::Metadata => LocalEvent::Metadata(path),
            WatchKind::Remove => LocalEvent::Removed(path),
        });
    }
    out
}
