use std::collections::{HashMap, HashSet};

use crate::hash::SubtreeRoot;
use crate::index;
use crate::keys::format_hex_key;
use crate::path::CanonicalPath;
use crate::protocol::{CHANGES_PAGE_MAX_BYTES, CheckoutAck, CheckoutRef, ProtocolMessage};
use crate::rules::roots_match_for_checkout;
use crate::storage::CheckoutId;

use super::roster::{CheckoutName, SlaveId};
use super::{Master, MasterError, Reply};

impl Master {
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
        let mut case_insensitive: HashSet<CheckoutName> = HashSet::new();
        let mut denied = Vec::new();
        for checkout in &checkouts {
            if !acl.allows_central(&checkout.central) {
                denied.push(checkout.central.clone());
                continue;
            }
            let ck_name = CheckoutName::new(&checkout.id);
            if live.insert(ck_name.clone(), checkout.central.clone()).is_some() {
                return Ok(Reply::Send(reject_all(
                    &checkouts,
                    &format!("duplicate checkout id {}", checkout.id),
                )));
            }
            if checkout.case_insensitive {
                case_insensitive.insert(ck_name);
            }
        }
        if !denied.is_empty() {
            return Ok(Reply::Send(ProtocolMessage::SubscribeReject {
                reason: "central is outside allowed_prefixes".into(),
                denied_centrals: denied,
            }));
        }

        let slave = SlaveId::new(slave_id);
        let notifies = session_id.and_then(|id| self.pending_notifies.remove(&id));
        let installed = self.roster.install(
            peer,
            slave.clone(),
            live,
            &case_insensitive,
            session_id,
            notifies,
        );
        self.drop_peer_uploads(&peer);
        if let Some(displaced) = installed.displaced_peer {
            self.drop_peer_uploads(&displaced);
            log::info!(
                "slave {} replaced its session; {} is no longer live",
                slave.as_str(),
                format_hex_key(&displaced)
            );
        }
        let active_checkouts: HashSet<&str> = checkouts.iter().map(|c| c.id.as_str()).collect();
        self.store
            .prune_slave_checkouts(slave.as_str(), &active_checkouts)
            .map_err(MasterError::index)?;
        self.maybe_gc_tombstones()?;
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
        let master_seq = self.master_seq()?;
        Ok(Reply::Send(ProtocolMessage::SubscribeAck {
            checkouts: acks,
            master_seq,
        }))
    }

    pub(super) fn on_root_report(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
        seq: u64,
    ) -> Result<ProtocolMessage, MasterError> {
        let (session, _) = match self.check_session_path(&peer, &checkout_id, &path, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(msg),
        };
        let master_seq = self.master_seq()?;
        let master_root = index::subtree_root(&self.store, &CheckoutId::master(), &path)
            .map_err(MasterError::index)?;
        let matched = seq == master_seq
            && roots_match_for_checkout(
                &session.central,
                &path,
                Some(root),
                Some(master_root),
            );
        if matched && path == session.central {
            self.store
                .record_slave_synced_seq(session.slave.as_str(), &checkout_id, master_seq)
                .map_err(MasterError::index)?;
            self.maybe_gc_tombstones()?;
        }
        Ok(ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            master_root,
            seq: master_seq,
        })
    }

    pub(super) fn on_get_changes(
        &self,
        peer: [u8; 32],
        checkout_id: String,
        since_seq: u64,
        until_seq: Option<u64>,
        max_bytes: u32,
    ) -> Result<ProtocolMessage, MasterError> {
        let checkout = CheckoutName::new(&checkout_id);
        let session = match self.live_checkout(&peer, &checkout) {
            Ok(session) => session,
            Err(err) => return Ok(err.into_error(&checkout)),
        };
        let page = self
            .store
            .read_changes_since(
                &session.central,
                since_seq,
                until_seq,
                max_bytes.clamp(1, CHANGES_PAGE_MAX_BYTES),
            )
            .map_err(MasterError::index)?;
        // Only unbounded sequential pulls confirm contiguous slave progress;
        // pipelined bounded windows (`until_seq.is_some()`) may arrive out of
        // order and confirm progress via `RootReport` once applied in order.
        if until_seq.is_none() {
            let confirmed_seq = if page.entries.is_empty() && !page.truncated {
                page.next_seq
            } else {
                since_seq.min(page.master_seq)
            };
            self.store
                .record_slave_synced_seq(session.slave.as_str(), &checkout_id, confirmed_seq)
                .map_err(MasterError::index)?;
            self.maybe_gc_tombstones()?;
        }
        Ok(ProtocolMessage::ChangesResponse {
            checkout_id,
            since_seq,
            entries: page.entries,
            next_seq: page.next_seq,
            master_seq: page.master_seq,
            truncated: page.truncated,
        })
    }
}

fn reject_all(checkouts: &[CheckoutRef], reason: &str) -> ProtocolMessage {
    ProtocolMessage::SubscribeReject {
        reason: reason.into(),
        denied_centrals: checkouts.iter().map(|c| c.central.clone()).collect(),
    }
}
