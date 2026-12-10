use std::collections::HashMap;
use std::time::Instant;

use crate::apply::ContentHook;
use crate::hash::SubtreeRoot;
use crate::index;
use crate::keys::format_hex_key;
use crate::meta::EntryKind;
use crate::path::{CanonicalPath, EntryName};
use crate::peers::PeerName;
use crate::protocol::{
    CheckoutAck, CheckoutRef, MAX_DIR_LIST_PAYLOAD, ProtocolMessage, RestoreEpoch,
    dir_list_fixed_payload_len,
};
use crate::storage::CheckoutId;

use super::roster::{CheckoutName, SlaveId};
use super::{Master, MasterError, Reply};

impl<C: ContentHook> Master<C> {
    pub(super) fn on_subscribe(
        &mut self,
        session_id: Option<u64>,
        peer: [u8; 32],
        slave_id: String,
        checkouts: Vec<CheckoutRef>,
    ) -> Result<Reply, MasterError> {
        let Some(acl) = self.cfg.acl_for_public_key(&peer) else {
            return Ok(Reply::Send(reject_all(&checkouts, "unknown static key")));
        };
        if checkouts.len() > self.cfg.max_checkouts_per_slave() as usize {
            return Ok(Reply::Send(reject_all(&checkouts, "too many checkouts")));
        }

        let mut live: HashMap<CheckoutName, CanonicalPath> = HashMap::new();
        let mut denied = Vec::new();
        for checkout in &checkouts {
            if !acl.allows_central(&checkout.central) {
                denied.push(checkout.central.clone());
                continue;
            }
            if live
                .insert(CheckoutName::new(&checkout.id), checkout.central.clone())
                .is_some()
            {
                return Ok(Reply::Send(reject_all(
                    &checkouts,
                    &format!("duplicate checkout id {}", checkout.id),
                )));
            }
        }
        if !denied.is_empty() {
            return Ok(Reply::Send(ProtocolMessage::SubscribeReject {
                reason: "central is outside allowed_prefixes".into(),
                denied_centrals: denied,
            }));
        }

        let slave = SlaveId::new(slave_id);
        self.recovery.on_slave_disconnected(&slave);
        let notifies = session_id.and_then(|id| self.pending_notifies.remove(&id));
        let installed = self
            .roster
            .install(peer, slave.clone(), live.clone(), session_id, notifies);
        self.drop_pending(peer);
        if let Some(displaced) = installed.displaced_peer {
            self.drop_pending(displaced);
            log::info!(
                "slave {} replaced its session; {} is no longer live",
                slave.as_str(),
                format_hex_key(&displaced)
            );
        }
        if let Some(dropped) = installed.dropped_slave {
            self.recovery.on_slave_disconnected(&dropped);
            if let Some(name) = PeerName::parse(dropped.as_str()) {
                self.board.note_disconnect(&name);
            }
        }
        if let Some(name) = PeerName::parse(slave.as_str()) {
            if let Some(generation) = self.roster.generation(&peer) {
                self.board.note_session(&name, generation, Instant::now());
            }
        }
        self.publish_peers(Instant::now());
        let mut acks = Vec::with_capacity(checkouts.len());
        for checkout in checkouts {
            acks.push(CheckoutAck {
                master_root: index::subtree_root(
                    &self.store,
                    &CheckoutId::master(),
                    &checkout.central,
                )
                .map_err(MasterError::index)?,
                id: checkout.id,
                central: checkout.central,
            });
        }
        let ack = ProtocolMessage::SubscribeAck { checkouts: acks };
        let recovery_entries = self.recovery_entries_for_slave(&slave, &live);
        let epochs = self
            .store
            .restore_epochs()
            .map_err(MasterError::index)?
            .into_iter()
            .filter(|(prefix, _)| !self.recovery.marks.contains_key(prefix))
            .map(|(prefix, generation)| RestoreEpoch { prefix, generation })
            .collect::<Vec<_>>();
        let mut msgs = Vec::new();
        if !recovery_entries.is_empty() {
            msgs.push(ProtocolMessage::RecoveryState {
                entries: recovery_entries,
            });
        }
        if !epochs.is_empty() {
            msgs.push(ProtocolMessage::RestoreEpochs { epochs });
        }
        msgs.push(ack);
        if msgs.len() == 1 {
            Ok(Reply::Send(msgs.pop().unwrap()))
        } else {
            Ok(Reply::SendMany(msgs))
        }
    }

    pub(super) fn on_root_report(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
    ) -> Result<ProtocolMessage, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, false) {
            return Ok(msg);
        }
        let master_root = index::subtree_root(&self.store, &CheckoutId::master(), &path)
            .map_err(MasterError::index)?;
        Ok(ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched: root == master_root,
            master_root,
        })
    }

    pub(super) fn on_dir_list(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
    ) -> Result<ProtocolMessage, MasterError> {
        if let Err(msg) = self.check_session_path(&peer, &checkout_id, &path, true) {
            return Ok(msg);
        }
        match self.meta(&path)? {
            Some(meta) if meta.kind != EntryKind::Dir => Ok(ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new: meta,
                basis: None,
            }),
            _ => {
                let base_len = dir_list_fixed_payload_len(&checkout_id, &path, after.as_ref());
                let (entries, more) = index::list_children_page(
                    &self.store,
                    &CheckoutId::master(),
                    &path,
                    after.as_ref(),
                    base_len,
                    MAX_DIR_LIST_PAYLOAD,
                )
                .map_err(MasterError::index)?;
                Ok(ProtocolMessage::DirListResponse {
                    checkout_id,
                    path,
                    after,
                    entries,
                    more,
                })
            }
        }
    }
}

fn reject_all(checkouts: &[CheckoutRef], reason: &str) -> ProtocolMessage {
    ProtocolMessage::SubscribeReject {
        reason: reason.into(),
        denied_centrals: checkouts.iter().map(|c| c.central.clone()).collect(),
    }
}
