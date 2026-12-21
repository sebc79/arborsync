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
        self.prune_synced_seqs(|peer, ck| peer != slave.as_str() || active_checkouts.contains(ck));
        let mut acks = Vec::with_capacity(checkouts.len());
        for checkout in checkouts {
            if checkout.conflicts > 0 {
                self.roster.set_conflicts(&slave, &CheckoutName::new(&checkout.id), checkout.conflicts);
            }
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
        let master_epoch = self.store.master_epoch().map_err(MasterError::index)?;
        Ok(Reply::Send(ProtocolMessage::SubscribeAck {
            checkouts: acks,
            master_seq,
            master_epoch,
            ignore: self.cfg.ignore_patterns().to_vec(),
        }))
    }

    pub(super) fn on_root_report(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        path: CanonicalPath,
        root: SubtreeRoot,
        seq: u64,
        conflicts: u64,
    ) -> Result<ProtocolMessage, MasterError> {
        let (session, _) = match self.check_session_path(&peer, &checkout_id, &path, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(msg),
        };
        self.roster.set_conflicts(&session.slave, &CheckoutName::new(&checkout_id), conflicts);
        let master_seq = self.master_seq()?;
        let matched = if seq == master_seq {
            let master_root = index::subtree_root(&self.store, &CheckoutId::master(), &path)
                .map_err(MasterError::index)?;
            roots_match_for_checkout(&session.central, &path, Some(root), Some(master_root))
        } else {
            false
        };
        if matched && path == session.central {
            self.record_synced_seq(session.slave.as_str(), &checkout_id, master_seq);
        }
        Ok(ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            seq: master_seq,
        })
    }

    pub(super) fn on_get_changes(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        since_seq: u64,
        after_path: Option<CanonicalPath>,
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
                after_path.as_ref(),
                max_bytes.clamp(1, CHANGES_PAGE_MAX_BYTES),
            )
            .map_err(MasterError::index)?;
        let confirmed_seq = if page.entries.is_empty() && !page.truncated && after_path.is_none() {
            page.next_seq
        } else {
            since_seq.min(page.master_seq)
        };
        self.record_synced_seq(session.slave.as_str(), &checkout_id, confirmed_seq);
        Ok(ProtocolMessage::ChangesResponse {
            checkout_id,
            entries: page.entries,
            next_seq: page.next_seq,
            next_after_path: page.next_after_path,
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
