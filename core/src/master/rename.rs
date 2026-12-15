use std::collections::HashSet;
use std::path::Path;

use crate::apply;
use crate::hash::FileNode;
use crate::hashing::HashPlan;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host, strip_central};
use crate::protocol::ProtocolMessage;
use crate::rules::{RenameFanoutRoute, route_rename_fanout};
use crate::storage::CheckoutId;

use super::roster::{InterestKey, Origin};
use super::{CasDecision, Fanout, Master, MasterError, Reply, decide_cas, path_is_reserved};

impl Master {
    pub(super) fn on_rename(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<Reply, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &from, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(Reply::Send(msg)),
        };
        if !session.central.covers(&to) {
            return Ok(Reply::Send(ProtocolMessage::error(
                "outside_central",
                format!("{} is not under the subscribed central", to.as_str()),
            )));
        }
        if let Some(msg) = self.check_steady_write(&session.slave, &checkout, &[&from, &to]) {
            return Ok(Reply::Send(msg));
        }
        for p in [&from, &to] {
            if path_is_reserved(&session.central, p) {
                return Ok(Reply::Send(ProtocolMessage::error(
                    "reserved_name",
                    p.as_str(),
                )));
            }
        }
        if from.as_str() == "/" || to.as_str() == "/" {
            return Ok(Reply::Send(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            )));
        }
        if from.covers(&to) || to.covers(&from) {
            return Ok(Reply::Send(ProtocolMessage::error(
                "invalid_rename",
                format!("cannot rename {} to {}", from.as_str(), to.as_str()),
            )));
        }
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &from);
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &to);

        let current_from = self.meta(&from)?;
        let current_to = self.meta(&to)?;
        if let CasDecision::Reject { current } =
            decide_cas(current_to.as_ref(), None, Some(to_new.kind()))
        {
            return Ok(Reply::Send(ProtocolMessage::CasReject {
                checkout_id,
                path: to,
                current,
            }));
        }
        if self.has_non_dir_ancestor(&to)? {
            return Ok(Reply::Send(ProtocolMessage::CasReject {
                checkout_id,
                path: to,
                current: current_to,
            }));
        }
        if let CasDecision::Reject { current } =
            decide_cas(current_from.as_ref(), Some(from_basis), None)
        {
            return Ok(Reply::Send(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current,
            }));
        }
        let from_previous = current_from.expect("from CAS accepted a live path");
        let content_matches =
            to_new.kind() == from_previous.kind() && to_new.content() == from_previous.content();
        if !content_matches {
            return Ok(Reply::Send(ProtocolMessage::CasReject {
                checkout_id,
                path: from,
                current: Some(from_previous),
            }));
        }

        let expected_from = apply::ExpectedEntry::from_meta(&from_previous);
        let committed = match apply::mutate_rename(
            &self.central_root,
            &from,
            &to,
            expected_from,
            &to_new,
        )? {
            apply::RenameMutationResult::Applied(committed) => committed,
            apply::RenameMutationResult::DivergedFrom(obs) => {
                return Ok(Reply::Send(ProtocolMessage::CasReject {
                    checkout_id,
                    path: from,
                    current: obs.into_meta(),
                }));
            }
            apply::RenameMutationResult::DivergedTo(obs) => {
                return Ok(Reply::Send(ProtocolMessage::CasReject {
                    checkout_id,
                    path: to,
                    current: obs.into_meta(),
                }));
            }
        };
        self.inflight.arm(to.clone(), to_new.inflight_hash());
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        if let Err(err) = self.commit_rename(&origin, &from, &to, &from_previous, &to_new) {
            committed.rollback();
            self.inflight.disarm(&to);
            return Err(err);
        }
        let accept_from = ProtocolMessage::CasAccept {
            checkout_id: checkout_id.clone(),
            path: from,
            file_node: None,
        };
        let accept_to = ProtocolMessage::CasAccept {
            checkout_id,
            path: to,
            file_node: Some(file_node(&to_new)),
        };
        Ok(Reply::SendMany(vec![accept_from, accept_to]))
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

        let mut keys: HashSet<InterestKey> = self.roster.interested(from).into_iter().collect();
        keys.extend(self.roster.interested(to));
        if from_previous.is_dir() {
            keys.extend(self.roster.interested_under(from));
        }
        if to_new.is_dir() {
            keys.extend(self.roster.interested_under(to));
        }

        let need_from_tree = from_previous.is_dir()
            && keys.iter().any(|key| {
                !origin.committed(key)
                    && self.roster.central_of(key).is_some_and(|central| {
                        route_rename_fanout(central, from, to) == RenameFanoutRoute::DeleteFrom
                    })
            });
        let from_entries = if need_from_tree {
            let mut entries = self
                .store
                .range_meta(&CheckoutId::master(), from)
                .map_err(MasterError::index)?;
            entries.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            Vec::new()
        };

        self.index_ancestors(to)?;
        self.rename_index(from, to, to_new, index::LastSynced::AdoptLeaf)?;

        let need_to_tree = to_new.is_dir()
            && keys.iter().any(|key| {
                !origin.committed(key)
                    && self.roster.central_of(key).is_some_and(|central| {
                        route_rename_fanout(central, from, to) == RenameFanoutRoute::AnnounceTo
                    })
            });
        let to_entries = if need_to_tree {
            let mut entries = self
                .store
                .range_meta(&CheckoutId::master(), to)
                .map_err(MasterError::index)?;
            entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            Vec::new()
        };

        for key in keys {
            if origin.committed(&key) {
                continue;
            }
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            let checkout_id = key.checkout.as_str().to_string();
            match route_rename_fanout(&central, from, to) {
                RenameFanoutRoute::Rename => {
                    let payload = Fanout::Rename {
                        from: from.clone(),
                        to: to.clone(),
                        from_basis: file_node(from_previous),
                        to_new: to_new.clone(),
                    };
                    self.roster
                        .push(&key, payload.to_message(checkout_id, from));
                }
                RenameFanoutRoute::DeleteFrom => {
                    if from_previous.is_dir() {
                        for (entry_path, entry_meta) in &from_entries {
                            if central.covers(entry_path)
                                && entry_path != &central
                                && !path_is_reserved(&central, entry_path)
                            {
                                self.roster.push(
                                    &key,
                                    ProtocolMessage::Delete {
                                        checkout_id: checkout_id.clone(),
                                        path: entry_path.clone(),
                                        basis: file_node(entry_meta),
                                    },
                                );
                            }
                        }
                    } else if central.covers(from)
                        && from != &central
                        && !path_is_reserved(&central, from)
                    {
                        self.roster.push(
                            &key,
                            ProtocolMessage::Delete {
                                checkout_id,
                                path: from.clone(),
                                basis: file_node(from_previous),
                            },
                        );
                    }
                }
                RenameFanoutRoute::AnnounceTo => {
                    if to_new.is_dir() {
                        for (entry_path, entry_meta) in &to_entries {
                            if central.covers(entry_path) && !path_is_reserved(&central, entry_path)
                            {
                                self.roster.push(
                                    &key,
                                    ProtocolMessage::FileAnnounce {
                                        checkout_id: checkout_id.clone(),
                                        path: entry_path.clone(),
                                        new: entry_meta.clone(),
                                        basis: None,
                                    },
                                );
                            }
                        }
                    } else if central.covers(to) && !path_is_reserved(&central, to) {
                        self.roster.push(
                            &key,
                            ProtocolMessage::FileAnnounce {
                                checkout_id,
                                path: to.clone(),
                                new: to_new.clone(),
                                basis: None,
                            },
                        );
                    }
                }
                RenameFanoutRoute::Skip => {}
            }
        }
        Ok(())
    }

    pub(super) fn note_renamed(
        &mut self,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<HashPlan, MasterError> {
        let from_reserved = from.has_reserved_root_name();
        let to_reserved = to.has_reserved_root_name();
        if from_reserved && to_reserved {
            return Ok(HashPlan::default());
        }
        if from_reserved {
            return self.note_changed(to);
        }
        let host_from = canonical_to_host(&self.central_root, &from);
        let from_present =
            meta::still_present(&host_from).map_err(MasterError::io(&host_from))?;
        if to_reserved {
            if from_present {
                return self.note_changed(from);
            }
            self.note_removed(&from)?;
            return Ok(HashPlan::default());
        }
        if from == to || from.covers(&to) || to.covers(&from) {
            return self.note_changed(to);
        }
        let from_previous = self.meta(&from)?;
        let Some(from_previous) = from_previous else {
            let mut plan = self.note_changed(to)?;
            if from_present {
                plan.append(self.note_changed(from)?);
            }
            return Ok(plan);
        };
        let host_to = canonical_to_host(&self.central_root, &to);
        let found = match meta::collect_for_rescan_status(&host_to, Some(&from_previous))
            .map_err(MasterError::io(&host_to))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                if from_present {
                    return self.note_changed(from);
                }
                self.note_removed(&from)?;
                return Ok(HashPlan::default());
            }
            meta::Collected::Skipped => return Ok(HashPlan::default()),
        };
        if self.inflight.consume_if_echo(&to, &found.content_hash()) {
            return Ok(HashPlan::default());
        }
        let same_content =
            found.kind() == from_previous.kind() && found.content() == from_previous.content();
        let dir_matches = if from_present && found.is_dir() {
            found == from_previous && self.dir_index_matches_disk(&from, &host_to)?
        } else {
            true
        };
        if !same_content || !dir_matches {
            self.inflight.disarm(&from);
            let mut plan = if from_present {
                self.note_changed(from)?
            } else {
                self.note_removed(&from)?;
                HashPlan::default()
            };
            let walk = found.is_dir();
            self.note_present(to.clone(), found)?;
            if walk {
                plan.append(self.plan_existing_children(&to)?);
            }
            return Ok(plan);
        }
        self.commit_rename(&Origin::Local, &from, &to, &from_previous, &found)?;
        if from_present {
            return self.note_changed(from);
        }
        Ok(HashPlan::default())
    }

    fn dir_index_matches_disk(
        &self,
        from: &CanonicalPath,
        to_host: &Path,
    ) -> Result<bool, MasterError> {
        let indexed = self
            .store
            .range_meta(&CheckoutId::master(), from)
            .map_err(MasterError::index)?;
        for (entry_path, indexed_meta) in indexed {
            if &entry_path == from {
                continue;
            }
            let rel = strip_central(from, &entry_path)?;
            let child_host = canonical_to_host(to_host, &rel);
            match meta::inspect_for_hash(&child_host, Some(&indexed_meta))
                .map_err(MasterError::io(&child_host))?
            {
                meta::Inspected::Ready(live) => {
                    if live != indexed_meta {
                        return Ok(false);
                    }
                }
                meta::Inspected::Absent | meta::Inspected::NeedHash(_) => return Ok(false),
                meta::Inspected::Skipped => {}
            }
        }
        Ok(true)
    }
}
