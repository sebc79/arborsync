use std::collections::HashSet;

use crate::apply::{self, ContentHook};
use crate::hash::FileNode;
use crate::hashing::HashPlan;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::ProtocolMessage;

use super::roster::{InterestKey, Origin};
use super::{CasDecision, Fanout, Master, MasterError, decide_cas, path_is_reserved};

impl<C: ContentHook> Master<C> {
    pub(super) fn on_rename(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<ProtocolMessage, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &from, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(msg),
        };
        if !session.central.covers(&to) {
            return Ok(ProtocolMessage::error(
                "outside_central",
                format!("{} is not under the subscribed central", to.as_str()),
            ));
        }
        if self.overlaps_wipe(&from) || self.overlaps_wipe(&to) {
            return Ok(ProtocolMessage::error("wiping", from.as_str()));
        }
        for p in [&from, &to] {
            if path_is_reserved(&session.central, p) {
                return Ok(ProtocolMessage::error("reserved_name", p.as_str()));
            }
        }
        if from.as_str() == "/" || to.as_str() == "/" {
            return Ok(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ));
        }
        if !to_new.is_valid() {
            return Ok(ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    to.as_str()
                ),
            ));
        }
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &from);
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &to);

        let current_from = self.meta(&from)?;
        let current_to = self.meta(&to)?;
        if let CasDecision::Reject { current } =
            decide_cas(current_to.as_ref(), None, Some(to_new.kind))
        {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: to,
                current,
            });
        }
        if let CasDecision::Reject { current } =
            decide_cas(current_from.as_ref(), Some(from_basis), None)
        {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current,
            });
        }
        let from_previous = current_from.expect("from CAS accepted a live path");
        let content_matches = to_new.kind == from_previous.kind
            && (to_new.kind == EntryKind::Dir
                || (to_new.content_hash == from_previous.content_hash
                    && to_new.size == from_previous.size));
        if !content_matches {
            return Ok(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current: Some(from_previous),
            });
        }

        apply::rename_live(&self.central_root, &from, &to, &to_new)?;
        self.inflight.arm(to.clone(), to_new.inflight_hash());
        let origin = Origin::Slave {
            slave: session.slave,
            checkout: checkout.clone(),
        };
        self.commit_rename(&origin, &from, &to, &from_previous, &to_new)?;
        self.roster.push_peer_checkout(
            &peer,
            &checkout,
            ProtocolMessage::CasAccept {
                checkout_id: checkout_id.clone(),
                path: from,
                file_node: None,
            },
        );
        Ok(ProtocolMessage::CasAccept {
            checkout_id,
            path: to,
            file_node: Some(file_node(&to_new)),
        })
    }

    pub(super) fn commit_rename(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<(), MasterError> {
        self.drop_pending_under(from);
        self.drop_pending_under(to);
        self.write_index(from, None, index::LastSynced::AdoptLeaf)?;
        self.index_ancestors(to)?;
        self.write_index(to, Some(to_new), index::LastSynced::AdoptLeaf)?;
        if to_new.kind == EntryKind::Dir {
            self.reindex_descendants(to, index::LastSynced::AdoptLeaf)?;
        }

        let mut keys: HashSet<InterestKey> = self.roster.interested(from).into_iter().collect();
        keys.extend(self.roster.interested(to));
        for key in keys {
            if origin.committed(&key) {
                continue;
            }
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            let checkout_id = key.checkout.as_str().to_string();
            let covers_from = central.covers(from);
            let covers_to = central.covers(to);
            let payload = match (covers_from, covers_to) {
                (true, true) => Fanout::Rename {
                    from: from.clone(),
                    to: to.clone(),
                    from_basis: file_node(from_previous),
                    to_new: to_new.clone(),
                },
                (true, false) => Fanout::Remove {
                    basis: file_node(from_previous),
                },
                (false, true) => Fanout::Announce {
                    new: to_new.clone(),
                    basis: None,
                },
                (false, false) => continue,
            };
            let path = if covers_from { from } else { to };
            self.roster
                .push(&key, payload.to_message(checkout_id, path));
        }
        Ok(())
    }

    pub(super) fn note_renamed(
        &mut self,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<HashPlan, MasterError> {
        if from.has_reserved_root_name() || to.has_reserved_root_name() {
            return Ok(HashPlan::default());
        }
        let host_to = canonical_to_host(&self.central_root, &to);
        let from_previous = self.meta(&from)?;
        let found = match meta::collect_for_rescan_status(&host_to, from_previous.as_ref())
            .map_err(MasterError::io(&host_to))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.note_removed(&from)?;
                return Ok(HashPlan::default());
            }
            meta::Collected::Skipped => return Ok(HashPlan::default()),
        };
        if self.inflight.consume_if_echo(&to, &found.content_hash) {
            return Ok(HashPlan::default());
        }
        let Some(from_previous) = from_previous else {
            self.note_present(to, found)?;
            return Ok(HashPlan::default());
        };
        let current_to = self.meta(&to)?;
        if current_to.as_ref() == Some(&found) && self.meta(&from)?.is_none() {
            return Ok(HashPlan::default());
        }
        self.commit_rename(&Origin::Local, &from, &to, &from_previous, &found)?;
        Ok(HashPlan::default())
    }

    fn reindex_descendants(
        &mut self,
        dir: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), MasterError> {
        let disk = self.walk_prefix(dir)?;
        for (path, found) in disk {
            if &path == dir {
                continue;
            }
            let current = self.meta(&path)?;
            if current.as_ref() == Some(&found) {
                continue;
            }
            self.write_index(&path, Some(&found), last_synced)?;
        }
        Ok(())
    }
}
