use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use crate::apply::{self, ContentBytes, ContentHook};
use crate::hash::SubtreeRoot;
use crate::index;
use crate::merkle::{empty_dir_node, file_node};
use crate::meta::{self, EntryKind, FileMetadata, Inspected, PathPresence};
use crate::path::{CanonicalPath, canonical_to_host};
use crate::protocol::ProtocolMessage;
use crate::recovery::{
    AbortPolicy, CheckoutEpochReport, ClearedEpoch, EpochId, MasterRecoveryMark,
    MasterRecoveryView, PreviewChange, RecoveryClaim, RecoveryEntry, RecoveryPhaseView,
    RecoveryPreview, SealedEpoch, SlaveConvergenceView, SlaveEpochRecord, WireRecoveryKind,
    prefixes_overlap, unix_now, valid_token,
};
use crate::storage::{CheckoutId, RedbStorage};
use crate::transfer::SignatureJob;

use super::roster::{CheckoutName, InterestKey, Origin, SlaveId};
use super::{
    AnnouncePlan, Master, MasterError, MasterPendingMeta, PreparedDelete, Reply, path_is_reserved,
};

#[derive(Debug, thiserror::Error)]
pub enum RecoveryControlError {
    #[error("unknown slave {0}")]
    UnknownSlave(String),
    #[error("slave {slave} is not allowed to access prefix {prefix}")]
    PrefixNotAllowed { slave: String, prefix: String },
    #[error("checkout {checkout} on {slave} has central {central}, which does not cover {prefix}")]
    CheckoutDoesNotCover {
        slave: String,
        checkout: String,
        central: String,
        prefix: String,
    },
    #[error("invalid recovery token {0}")]
    InvalidToken(String),
    #[error("recovery already active on overlapping prefix {0} (pass --replace to replace it)")]
    OverlappingActive(String),
    #[error("no active recovery at {0}")]
    NotRecovering(String),
    #[error("recovery at {prefix} has not converged yet ({reason})")]
    NotConverged { prefix: String, reason: String },
    #[error(
        "recovery at {prefix} already applied {writes} change(s) to central; re-run abort with --seal-partial or --resume-steady"
    )]
    PartialAbortNeedsPolicy { prefix: String, writes: u64 },
    #[error("source {slave}:{checkout} is not connected or has not armed recovery push for {prefix}")]
    SourceNotArmed {
        slave: String,
        checkout: String,
        prefix: String,
    },
    #[error("source {slave}:{checkout} token mismatch")]
    TokenMismatch { slave: String, checkout: String },
    #[error(transparent)]
    Master(#[from] MasterError),
}

#[derive(Clone, Debug)]
pub struct StartRecoveryRequest {
    pub prefix: CanonicalPath,
    pub source_slave: String,
    pub source_checkout: String,
    pub token: Option<String>,
    pub hold: bool,
    pub replace: bool,
}

#[derive(Clone, Debug)]
pub struct StartRecoveryOutcome {
    pub view: MasterRecoveryView,
    pub source_already_armed: bool,
}

#[derive(Default)]
pub(super) struct RecoveryTracker {
    pub(super) marks: BTreeMap<CanonicalPath, MasterRecoveryMark>,
    active_claims: HashMap<(SlaveId, CheckoutName), RecoveryClaim>,
    session_cleared: HashMap<(SlaveId, CheckoutName), HashMap<CanonicalPath, (EpochId, u64)>>,
    session_quarantined: HashMap<(SlaveId, CheckoutName), HashSet<CanonicalPath>>,
    source_converged: HashMap<CanonicalPath, bool>,
    pending_previews: HashMap<EpochId, PendingPreview>,
    completed_previews: HashMap<EpochId, RecoveryPreview>,
}

struct PendingPreview {
    prefix: CanonicalPath,
    source_slave: SlaveId,
    source_checkout: CheckoutName,
}

impl RecoveryTracker {
    pub(super) fn load(store: &RedbStorage) -> Result<Self, MasterError> {
        let mut marks = BTreeMap::new();
        for (prefix, mark) in store.recovery_marks().map_err(MasterError::index)? {
            marks.insert(prefix, mark);
        }
        Ok(Self {
            marks,
            ..Self::default()
        })
    }

    pub(super) fn on_slave_disconnected(&mut self, slave: &SlaveId) {
        self.active_claims.retain(|(s, _), _| s != slave);
        self.session_cleared.retain(|(s, _), _| s != slave);
        self.session_quarantined.retain(|(s, _), _| s != slave);
        let reset: Vec<CanonicalPath> = self
            .marks
            .iter()
            .filter_map(|(prefix, mark)| match mark {
                MasterRecoveryMark::Recovering { source_slave, .. }
                    if source_slave == slave.as_str() =>
                {
                    Some(prefix.clone())
                }
                _ => None,
            })
            .collect();
        for prefix in reset {
            self.source_converged.remove(&prefix);
        }
    }

    pub(super) fn on_checkout_dropped(&mut self, slave: &SlaveId, checkout: &CheckoutName) {
        let key = (slave.clone(), checkout.clone());
        self.active_claims.remove(&key);
        self.session_cleared.remove(&key);
        self.session_quarantined.remove(&key);
    }

    pub(super) fn is_cleared(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        prefix: &CanonicalPath,
        epoch_id: EpochId,
        seq: u64,
    ) -> bool {
        self.session_cleared
            .get(&(slave.clone(), checkout.clone()))
            .and_then(|map| map.get(prefix))
            .is_some_and(|&(id, s)| id == epoch_id && s == seq)
    }

    pub(super) fn mark_cleared(
        &mut self,
        slave: SlaveId,
        checkout: CheckoutName,
        prefix: CanonicalPath,
        epoch_id: EpochId,
        seq: u64,
    ) {
        self.session_cleared
            .entry((slave, checkout))
            .or_default()
            .insert(prefix, (epoch_id, seq));
    }

    pub(super) fn has_active_overlapping(&self, path: &CanonicalPath) -> bool {
        self.marks.iter().any(|(prefix, mark)| {
            mark.is_recovering() && prefixes_overlap(prefix, path)
        })
    }

    pub(super) fn claim_matches(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        prefix: &CanonicalPath,
        expected_token: Option<&str>,
    ) -> bool {
        let Some(claim) = self.active_claims.get(&(slave.clone(), checkout.clone())) else {
            return false;
        };
        if &claim.prefix != prefix {
            return false;
        }
        expected_token.is_none_or(|want| want == claim.token)
    }

    pub(super) fn active_recovery_summary(&self) -> Option<String> {
        let mut parts: Vec<String> = self
            .marks
            .iter()
            .filter_map(|(prefix, mark)| match mark {
                MasterRecoveryMark::Recovering {
                    source_slave,
                    source_checkout,
                    ..
                } => Some(format!(
                    "{}({}:{})",
                    prefix.as_str(),
                    source_slave,
                    source_checkout
                )),
                MasterRecoveryMark::Sealed(_) => None,
            })
            .collect();
        if parts.is_empty() {
            return None;
        }
        parts.sort();
        Some(parts.join(","))
    }
}

impl<C: ContentHook> Master<C> {
    pub(super) fn check_steady_write(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        paths: &[&CanonicalPath],
    ) -> Option<ProtocolMessage> {
        for (prefix, mark) in &self.recovery.marks {
            if !paths.iter().any(|path| prefixes_overlap(prefix, path)) {
                continue;
            }
            match mark {
                MasterRecoveryMark::Recovering { .. } => {
                    return Some(ProtocolMessage::error(
                        "recovery_in_progress",
                        format!("{} is under active recovery", prefix.as_str()),
                    ));
                }
                MasterRecoveryMark::Sealed(sealed) => {
                    if !self
                        .recovery
                        .is_cleared(slave, checkout, prefix, sealed.epoch_id, sealed.seq)
                    {
                        return Some(ProtocolMessage::error(
                            "epoch_unapplied",
                            format!(
                                "{} requires recovery epoch {} ({})",
                                prefix.as_str(),
                                sealed.seq,
                                sealed.epoch_id.short_hex()
                            ),
                        ));
                    }
                }
            }
        }
        None
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn check_recovery_source_write(
        &self,
        slave: &SlaveId,
        checkout: &CheckoutName,
        epoch_id: EpochId,
        path: &CanonicalPath,
    ) -> Result<CanonicalPath, ProtocolMessage> {
        for (prefix, mark) in &self.recovery.marks {
            let MasterRecoveryMark::Recovering {
                epoch_id: active_id,
                source_slave,
                source_checkout,
                token,
                ..
            } = mark
            else {
                continue;
            };
            if *active_id != epoch_id {
                continue;
            }
            if source_slave != slave.as_str() || source_checkout != checkout.as_str() {
                return Err(ProtocolMessage::error(
                    "recovery_not_authorized",
                    format!(
                        "{}:{} is not the recovery source for {}",
                        slave.as_str(),
                        checkout.as_str(),
                        prefix.as_str()
                    ),
                ));
            }
            if !prefix.covers(path) {
                return Err(ProtocolMessage::error(
                    "outside_recovery_prefix",
                    format!("{} is outside recovery prefix {}", path.as_str(), prefix.as_str()),
                ));
            }
            if !self
                .recovery
                .claim_matches(slave, checkout, prefix, token.as_deref())
            {
                return Err(ProtocolMessage::error(
                    "recovery_not_authorized",
                    format!("missing matching recovery claim for {}", prefix.as_str()),
                ));
            }
            return Ok(prefix.clone());
        }
        Err(ProtocolMessage::error(
            "recovery_not_authorized",
            format!("no active recovery matching epoch {}", epoch_id.short_hex()),
        ))
    }

    pub(super) fn path_under_active_recovery(&self, path: &CanonicalPath) -> bool {
        self.recovery.has_active_overlapping(path)
    }

    pub(super) fn recovery_entries_for_slave(
        &self,
        slave: &SlaveId,
        checkouts: &HashMap<CheckoutName, CanonicalPath>,
    ) -> Vec<RecoveryEntry> {
        let mut out = Vec::new();
        for (prefix, mark) in &self.recovery.marks {
            let overlaps = checkouts
                .values()
                .any(|central| prefixes_overlap(central, prefix));
            if !overlaps {
                continue;
            }
            let entry = match mark {
                MasterRecoveryMark::Recovering {
                    seq,
                    epoch_id,
                    source_slave,
                    source_checkout,
                    token,
                    hold,
                    ..
                } => {
                    let ck = CheckoutName::new(source_checkout.as_str());
                    let granted = source_slave == slave.as_str()
                        && checkouts
                            .get(&ck)
                            .is_some_and(|central| central.covers(prefix))
                        && self
                            .recovery
                            .claim_matches(slave, &ck, prefix, token.as_deref());
                    RecoveryEntry {
                        prefix: prefix.clone(),
                        epoch_id: *epoch_id,
                        seq: *seq,
                        kind: WireRecoveryKind::Recovering {
                            source_checkout: granted.then(|| source_checkout.clone()),
                            hold: *hold,
                        },
                    }
                }
                MasterRecoveryMark::Sealed(sealed) => RecoveryEntry {
                    prefix: prefix.clone(),
                    epoch_id: sealed.epoch_id,
                    seq: sealed.seq,
                    kind: WireRecoveryKind::Sealed {
                        sealed_root: sealed.sealed_root,
                    },
                },
            };
            out.push(entry);
        }
        out
    }

    pub(super) fn on_epoch_report(
        &mut self,
        peer: [u8; 32],
        checkouts: Vec<CheckoutEpochReport>,
        claims: Vec<RecoveryClaim>,
    ) -> Result<Reply, MasterError> {
        let Some(slave) = self.roster.slave_of(&peer).cloned() else {
            return Ok(Reply::Send(ProtocolMessage::error(
                "not_subscribed",
                "no live session for this key",
            )));
        };

        for report in checkouts {
            let ck = CheckoutName::new(&report.checkout_id);
            let Some(central) = self.roster.checkout_central(&peer, &ck).cloned() else {
                continue;
            };
            let key = (slave.clone(), ck.clone());
            if report.quarantined_prefixes.is_empty() {
                self.recovery.session_quarantined.remove(&key);
            } else {
                self.recovery
                    .session_quarantined
                    .insert(key.clone(), report.quarantined_prefixes.into_iter().collect());
            }
            for entry in report.applied {
                if !prefixes_overlap(&central, &entry.prefix) {
                    continue;
                }
                let Some(MasterRecoveryMark::Sealed(sealed)) =
                    self.recovery.marks.get(&entry.prefix)
                else {
                    continue;
                };
                if sealed.epoch_id != entry.epoch_id || sealed.seq != entry.seq {
                    continue;
                }
                let master_rec = self
                    .store
                    .slave_epoch(slave.as_str(), ck.as_str(), &entry.prefix)
                    .map_err(MasterError::index)?;
                if master_rec.is_some_and(|rec| {
                    rec.epoch_id == sealed.epoch_id && rec.seq == sealed.seq
                }) {
                    self.recovery.mark_cleared(
                        slave.clone(),
                        ck.clone(),
                        entry.prefix,
                        sealed.epoch_id,
                        sealed.seq,
                    );
                }
            }
        }

        self.recovery.active_claims.retain(|(s, _), _| s != &slave);
        let mut newly_granted = Vec::new();
        for claim in claims {
            let ck = CheckoutName::new(&claim.checkout_id);
            let Some(central) = self.roster.checkout_central(&peer, &ck).cloned() else {
                continue;
            };
            if !central.covers(&claim.prefix) {
                continue;
            }
            let prefix = claim.prefix.clone();
            self.recovery
                .active_claims
                .insert((slave.clone(), ck.clone()), claim);
            if let Some(MasterRecoveryMark::Recovering {
                seq,
                epoch_id,
                source_slave,
                source_checkout,
                token,
                hold,
                ..
            }) = self.recovery.marks.get(&prefix).cloned()
            {
                if source_slave == slave.as_str()
                    && source_checkout == ck.as_str()
                    && self
                        .recovery
                        .claim_matches(&slave, &ck, &prefix, token.as_deref())
                {
                    self.survey_prefix_for_recovery(&prefix)?;
                    newly_granted.push(RecoveryEntry {
                        prefix,
                        epoch_id,
                        seq,
                        kind: WireRecoveryKind::Recovering {
                            source_checkout: Some(source_checkout),
                            hold,
                        },
                    });
                }
            }
        }
        let lost_claims: Vec<CanonicalPath> = self
            .recovery
            .marks
            .iter()
            .filter_map(|(prefix, mark)| match mark {
                MasterRecoveryMark::Recovering {
                    source_slave,
                    source_checkout,
                    token,
                    ..
                } if source_slave == slave.as_str() => {
                    let ck = CheckoutName::new(source_checkout.as_str());
                    (!self
                        .recovery
                        .claim_matches(&slave, &ck, prefix, token.as_deref()))
                    .then(|| prefix.clone())
                }
                _ => None,
            })
            .collect();
        for prefix in lost_claims {
            self.recovery.source_converged.remove(&prefix);
        }

        if newly_granted.is_empty() {
            Ok(Reply::Quiet)
        } else {
            Ok(Reply::Send(ProtocolMessage::RecoveryState {
                entries: newly_granted,
            }))
        }
    }

    pub fn plan_recovery_push(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
    ) -> Result<AnnouncePlan, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::RecoveryPush {
                checkout_id: checkout_id.clone(),
                epoch_id,
                path: path.clone(),
                new: new.clone(),
            },
        );
        if self.cfg.acl_for_public_key(&peer).is_none() {
            let reply = Reply::Hangup {
                reason: "unknown static key".into(),
                rate_limit: true,
            };
            self.record_reply(slave.as_deref(), &reply);
            return Ok(AnnouncePlan::Reply(reply));
        }
        let plan = self.on_recovery_push_plan(peer, checkout_id, epoch_id, path, new)?;
        match &plan {
            AnnouncePlan::Reply(reply) => self.record_reply(slave.as_deref(), reply),
            AnnouncePlan::Signature(job) => {
                self.status.outbound(
                    slave.as_deref(),
                    &ProtocolMessage::SignatureRequest {
                        checkout_id: job.checkout_id.clone(),
                        path: job.path.clone(),
                        want_hash: job.want_hash,
                        signature: Vec::new(),
                    },
                );
            }
        }
        Ok(plan)
    }

    pub(super) fn on_recovery_push(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
    ) -> Result<ProtocolMessage, MasterError> {
        match self.on_recovery_push_plan(peer, checkout_id, epoch_id, path, new)? {
            AnnouncePlan::Reply(Reply::Send(msg)) => Ok(msg),
            AnnouncePlan::Reply(_) => {
                unreachable!("on_recovery_push_plan only produces Reply::Send")
            }
            AnnouncePlan::Signature(job) => {
                let host = job.host.clone();
                job.try_build().map_err(MasterError::io(&host))
            }
        }
    }

    fn on_recovery_push_plan(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        new: FileMetadata,
    ) -> Result<AnnouncePlan, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(AnnouncePlan::Reply(Reply::Send(msg))),
        };
        let recovery_prefix =
            match self.check_recovery_source_write(&session.slave, &checkout, epoch_id, &path) {
                Ok(prefix) => prefix,
                Err(msg) => return Ok(AnnouncePlan::Reply(Reply::Send(msg))),
            };
        if path.as_str() == "/" && new.kind != EntryKind::Dir {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            ))));
        }
        if !new.is_valid() {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    path.as_str()
                ),
            ))));
        }
        if self.overlaps_wipe(&path) {
            return Ok(AnnouncePlan::Reply(Reply::Send(ProtocolMessage::error(
                "wiping",
                path.as_str(),
            ))));
        }

        let current = self.meta(&path)?;
        if current.as_ref() == Some(&new) {
            return Ok(AnnouncePlan::Reply(Reply::Send(
                ProtocolMessage::CasAccept {
                    checkout_id,
                    path,
                    file_node: Some(file_node(&new)),
                },
            )));
        }

        let origin = Origin::Slave {
            slave: session.slave.clone(),
            checkout: checkout.clone(),
        };

        if new.kind != EntryKind::Dir
            && current.as_ref().is_some_and(|live| {
                live.kind == new.kind
                    && live.size == new.size
                    && live.content_hash == new.content_hash
            })
        {
            let host = canonical_to_host(&self.central_root, &path);
            if apply::content_matches(&host, new.content_hash).map_err(MasterError::io(&host))? {
                self.pending
                    .remove(&(peer, checkout_id.clone(), path.clone()));
                self.publish_with(&path, &new, |root| apply::apply_meta_live(root, &path, &new))?;
                self.commit(&origin, &path, Some(&new), current.as_ref())?;
                self.bump_recovery_writes(&recovery_prefix)?;
                return Ok(AnnouncePlan::Reply(Reply::Send(
                    ProtocolMessage::CasAccept {
                        checkout_id,
                        path,
                        file_node: Some(file_node(&new)),
                    },
                )));
            }
        }

        match new.kind {
            EntryKind::Dir => {
                self.pending
                    .remove(&(peer, checkout_id.clone(), path.clone()));
                self.publish_with(&path, &new, |root| {
                    apply::replace_live(root, &path, &new, &[], current.as_ref())
                })?;
            }
            EntryKind::File | EntryKind::Symlink => match self.bodies.fetch(new.content_hash) {
                ContentBytes::AskSender => {
                    let host = canonical_to_host(&self.central_root, &path);
                    let skip_live = current.as_ref().is_some_and(|live| live.kind != new.kind);
                    let want_hash = new.content_hash;
                    let kind = new.kind;
                    self.pending.track(
                        (peer, checkout_id.clone(), path.clone()),
                        checkout_id.clone(),
                        path.clone(),
                        new,
                        MasterPendingMeta {
                            basis: None,
                            origin,
                            previous: current,
                            recovery_epoch: Some((recovery_prefix, epoch_id)),
                        },
                        Instant::now(),
                    );
                    if skip_live || kind != EntryKind::File {
                        return Ok(AnnouncePlan::Reply(Reply::Send(
                            ProtocolMessage::SignatureRequest {
                                checkout_id,
                                path,
                                want_hash,
                                signature: Vec::new(),
                            },
                        )));
                    }
                    return Ok(AnnouncePlan::Signature(SignatureJob {
                        checkout_id,
                        path,
                        want_hash,
                        kind,
                        host,
                        skip_live,
                    }));
                }
                ContentBytes::Whole(body) => {
                    self.pending
                        .remove(&(peer, checkout_id.clone(), path.clone()));
                    self.publish_with(&path, &new, |root| {
                        apply::replace_live(root, &path, &new, &body, current.as_ref())
                    })?;
                }
            },
        }

        let committed = file_node(&new);
        self.commit(&origin, &path, Some(&new), current.as_ref())?;
        self.bump_recovery_writes(&recovery_prefix)?;
        Ok(AnnouncePlan::Reply(Reply::Send(
            ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node: Some(committed),
            },
        )))
    }

    pub(super) fn on_recovery_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    ) -> Result<ProtocolMessage, MasterError> {
        if self.overlaps_wipe(&path) {
            return Ok(ProtocolMessage::error("wiping", path.as_str()));
        }
        match self.classify_recovery_delete(peer, checkout_id, epoch_id, path, recursive)? {
            RecoveryDeleteClass::Reply(msg) => Ok(msg),
            RecoveryDeleteClass::Accepted {
                recovery_prefix,
                path,
                previous,
                accept,
                origin,
            } => {
                apply::remove_live(&self.central_root, &path)?;
                self.commit_recovery_delete(&origin, &path, &previous)?;
                self.bump_recovery_writes(&recovery_prefix)?;
                Ok(accept)
            }
        }
    }

    pub fn prepare_recovery_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    ) -> Result<PreparedDelete, MasterError> {
        let slave = self.status_slave(&peer);
        self.status.inbound(
            slave.as_deref(),
            &ProtocolMessage::RecoveryDelete {
                checkout_id: checkout_id.clone(),
                epoch_id,
                path: path.clone(),
                recursive,
            },
        );
        if self.overlaps_wipe(&path) {
            return Ok(PreparedDelete::LaterRecovery {
                checkout_id,
                epoch_id,
                path,
                recursive,
            });
        }
        match self.classify_recovery_delete(peer, checkout_id, epoch_id, path, recursive)? {
            RecoveryDeleteClass::Reply(msg) => {
                self.record_reply(slave.as_deref(), &Reply::Send(msg.clone()));
                Ok(PreparedDelete::Reply(msg))
            }
            RecoveryDeleteClass::Accepted {
                recovery_prefix,
                path,
                previous,
                accept,
                origin,
            } => {
                self.wipes.start(path.clone());
                if let Err(err) = self
                    .commit_recovery_delete(&origin, &path, &previous)
                    .and_then(|()| self.bump_recovery_writes(&recovery_prefix))
                {
                    self.wipes.finish(&path);
                    self.wipe_ready.notify_waiters();
                    return Err(err);
                }
                self.record_reply(slave.as_deref(), &Reply::Send(accept.clone()));
                Ok(PreparedDelete::Reclaim {
                    reply: accept,
                    root: self.central_root.clone(),
                    path,
                })
            }
        }
    }

    fn classify_recovery_delete(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        recursive: bool,
    ) -> Result<RecoveryDeleteClass, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, true) {
            Ok(pair) => pair,
            Err(msg) => return Ok(RecoveryDeleteClass::Reply(msg)),
        };
        let recovery_prefix =
            match self.check_recovery_source_write(&session.slave, &checkout, epoch_id, &path) {
                Ok(prefix) => prefix,
                Err(msg) => return Ok(RecoveryDeleteClass::Reply(msg)),
            };
        if path.as_str() == "/" {
            return Ok(RecoveryDeleteClass::Reply(ProtocolMessage::error(
                "invalid_root",
                "cannot delete or replace root /",
            )));
        }
        self.drop_pending_under(&path);
        let Some(previous) = self.meta(&path)? else {
            return Ok(RecoveryDeleteClass::Reply(ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node: None,
            }));
        };
        if previous.kind == EntryKind::Dir && !recursive && self.dir_has_children(&path)? {
            return Ok(RecoveryDeleteClass::Reply(ProtocolMessage::error(
                "dir_not_empty",
                path.as_str(),
            )));
        }
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        Ok(RecoveryDeleteClass::Accepted {
            recovery_prefix,
            path: path.clone(),
            previous,
            accept: ProtocolMessage::CasAccept {
                checkout_id,
                path,
                file_node: None,
            },
            origin,
        })
    }

    fn commit_recovery_delete(
        &mut self,
        origin: &Origin,
        path: &CanonicalPath,
        previous: &FileMetadata,
    ) -> Result<(), MasterError> {
        self.drop_pending_under(path);

        let narrower_keys: Vec<InterestKey> = if previous.kind == EntryKind::Dir {
            self.roster
                .interested_under(path)
                .into_iter()
                .filter(|key| !origin.committed(key))
                .collect()
        } else {
            Vec::new()
        };
        let mut narrower_entries = Vec::new();
        if !narrower_keys.is_empty() {
            narrower_entries = self
                .store
                .range_meta(&CheckoutId::master(), path)
                .map_err(MasterError::index)?;
            narrower_entries
                .sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
        }

        self.write_index(path, None, index::LastSynced::AdoptLeaf)?;

        let basis = file_node(previous);
        for key in self.roster.interested(path) {
            if origin.committed(&key) {
                continue;
            }
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            if path == &central {
                if previous.kind == EntryKind::Dir {
                    for (entry_path, entry_meta) in &narrower_entries {
                        if central.covers(entry_path)
                            && entry_path != &central
                            && !path_is_reserved(&central, entry_path)
                        {
                            self.roster.push(
                                &key,
                                ProtocolMessage::Delete {
                                    checkout_id: key.checkout.as_str().to_string(),
                                    path: entry_path.clone(),
                                    basis: file_node(entry_meta),
                                },
                            );
                        }
                    }
                }
            } else {
                self.roster.push(
                    &key,
                    ProtocolMessage::Delete {
                        checkout_id: key.checkout.as_str().to_string(),
                        path: path.clone(),
                        basis,
                    },
                );
            }
        }

        for key in narrower_keys {
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            if &central == path {
                continue;
            }
            for (entry_path, entry_meta) in &narrower_entries {
                if central.covers(entry_path)
                    && entry_path != &central
                    && !path_is_reserved(&central, entry_path)
                {
                    self.roster.push(
                        &key,
                        ProtocolMessage::Delete {
                            checkout_id: key.checkout.as_str().to_string(),
                            path: entry_path.clone(),
                            basis: file_node(entry_meta),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn bump_recovery_writes(&mut self, prefix: &CanonicalPath) -> Result<(), MasterError> {
        let Some(mark) = self.recovery.marks.get_mut(prefix) else {
            return Ok(());
        };
        if let MasterRecoveryMark::Recovering { writes_applied, .. } = mark {
            *writes_applied = writes_applied.saturating_add(1);
            let snapshot = mark.clone();
            self.recovery.source_converged.insert(prefix.clone(), false);
            self.store
                .put_recovery_mark(prefix, &snapshot)
                .map_err(MasterError::index)?;
        }
        Ok(())
    }

    pub(super) fn on_recovery_root_report(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        epoch_id: EpochId,
        path: CanonicalPath,
        root: Option<SubtreeRoot>,
        rescan_complete: bool,
    ) -> Result<Reply, MasterError> {
        let (session, checkout) = match self.check_session_path(&peer, &checkout_id, &path, false) {
            Ok(pair) => pair,
            Err(msg) => return Ok(Reply::Send(msg)),
        };
        let master_root = index::subtree_root_opt(&self.store, &CheckoutId::master(), &path)
            .map_err(MasterError::index)?;
        let fallback_root = master_root.unwrap_or_else(|| empty_dir_node().into());

        let found = self
            .recovery
            .marks
            .iter()
            .find(|(_, mark)| mark.epoch_id() == epoch_id)
            .map(|(prefix, mark)| (prefix.clone(), mark.clone()));

        let Some((prefix, mark)) = found else {
            let matched =
                index::roots_match_for_checkout(&session.central, &path, root, master_root);
            return Ok(Reply::Send(ProtocolMessage::RootAck {
                checkout_id,
                path,
                matched,
                master_root: fallback_root,
            }));
        };

        match mark {
            MasterRecoveryMark::Recovering {
                source_slave,
                source_checkout,
                token,
                hold,
                ..
            } => {
                let is_source = source_slave == session.slave.as_str()
                    && source_checkout == checkout.as_str()
                    && path == prefix
                    && self
                        .recovery
                        .claim_matches(&session.slave, &checkout, &prefix, token.as_deref());
                if !is_source {
                    return Ok(Reply::Send(ProtocolMessage::RootAck {
                        checkout_id,
                        path,
                        matched: false,
                        master_root: fallback_root,
                    }));
                }

                let busy = self.has_pending_overlapping(&prefix) || self.overlaps_wipe(&prefix);
                let matched = rescan_complete && !busy && root == master_root;
                self.recovery.source_converged.insert(prefix.clone(), matched);

                if matched && !hold {
                    self.seal_active_recovery(&prefix, master_root)?;
                }
                Ok(Reply::Send(ProtocolMessage::RootAck {
                    checkout_id,
                    path,
                    matched,
                    master_root: fallback_root,
                }))
            }
            MasterRecoveryMark::Sealed(sealed) => {
                let matched = rescan_complete
                    && index::roots_match_for_checkout(&session.central, &path, root, master_root);
                if !matched {
                    return Ok(Reply::Send(ProtocolMessage::RootAck {
                        checkout_id,
                        path,
                        matched: false,
                        master_root: fallback_root,
                    }));
                }

                let mut cleared = Vec::new();
                let now = unix_now();
                let candidates: Vec<(CanonicalPath, SealedEpoch)> = self
                    .recovery
                    .marks
                    .iter()
                    .filter_map(|(ep_prefix, ep_mark)| match ep_mark {
                        MasterRecoveryMark::Sealed(s) => {
                            let covers_ep = path.covers(ep_prefix)
                                || (path == session.central && ep_prefix.covers(&session.central));
                            covers_ep.then(|| (ep_prefix.clone(), s.clone()))
                        }
                        MasterRecoveryMark::Recovering { .. } => None,
                    })
                    .collect();

                for (ep_prefix, ep_sealed) in candidates {
                    if ep_prefix == prefix && ep_sealed.epoch_id != sealed.epoch_id {
                        continue;
                    }
                    self.store
                        .put_slave_epoch(
                            session.slave.as_str(),
                            checkout.as_str(),
                            &ep_prefix,
                            SlaveEpochRecord {
                                epoch_id: ep_sealed.epoch_id,
                                seq: ep_sealed.seq,
                                converged_at_unix: now,
                            },
                        )
                        .map_err(MasterError::index)?;
                    self.recovery.mark_cleared(
                        session.slave.clone(),
                        checkout.clone(),
                        ep_prefix.clone(),
                        ep_sealed.epoch_id,
                        ep_sealed.seq,
                    );
                    if let Some(q) = self
                        .recovery
                        .session_quarantined
                        .get_mut(&(session.slave.clone(), checkout.clone()))
                    {
                        q.remove(&ep_prefix);
                    }
                    cleared.push(ClearedEpoch {
                        prefix: ep_prefix,
                        epoch_id: ep_sealed.epoch_id,
                        seq: ep_sealed.seq,
                    });
                }

                let ack = ProtocolMessage::RootAck {
                    checkout_id: checkout_id.clone(),
                    path,
                    matched: true,
                    master_root: fallback_root,
                };
                if cleared.is_empty() {
                    Ok(Reply::Send(ack))
                } else {
                    Ok(Reply::SendMany(vec![
                        ProtocolMessage::EpochCleared {
                            checkout_id,
                            epochs: cleared,
                        },
                        ack,
                    ]))
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_recovery_preview_result(
        &mut self,
        peer: [u8; 32],
        checkout_id: String,
        preview_id: EpochId,
        prefix: CanonicalPath,
        creates: u64,
        replaces: u64,
        deletes: u64,
        sample: Vec<PreviewChange>,
    ) -> Result<Reply, MasterError> {
        let Some(slave) = self.roster.slave_of(&peer).cloned() else {
            return Ok(Reply::Quiet);
        };
        let Some(pending) = self.recovery.pending_previews.remove(&preview_id) else {
            return Ok(Reply::Quiet);
        };
        if pending.source_slave != slave
            || pending.source_checkout.as_str() != checkout_id
            || pending.prefix != prefix
        {
            return Ok(Reply::Quiet);
        }
        self.recovery.completed_previews.insert(
            preview_id,
            RecoveryPreview {
                prefix,
                source_slave: slave.as_str().to_string(),
                source_checkout: checkout_id,
                creates,
                replaces,
                deletes,
                sample,
            },
        );
        Ok(Reply::Quiet)
    }

    fn seal_active_recovery(
        &mut self,
        prefix: &CanonicalPath,
        sealed_root: Option<SubtreeRoot>,
    ) -> Result<SealedEpoch, MasterError> {
        let Some(MasterRecoveryMark::Recovering {
            seq,
            epoch_id,
            source_slave,
            source_checkout,
            ..
        }) = self.recovery.marks.get(prefix).cloned()
        else {
            return Err(MasterError::Index(
                format!("no active recovery at {}", prefix.as_str()).into(),
            ));
        };
        let sealed = SealedEpoch {
            seq,
            epoch_id,
            sealed_root,
            sealed_at_unix: unix_now(),
        };
        self.store
            .seal_recovery_epoch(
                prefix,
                &sealed,
                Some((source_slave.as_str(), source_checkout.as_str())),
            )
            .map_err(MasterError::index)?;

        let subsumed: Vec<CanonicalPath> = self
            .recovery
            .marks
            .iter()
            .filter_map(|(other_prefix, other_mark)| {
                if other_prefix != prefix
                    && prefix.covers(other_prefix)
                    && matches!(other_mark, MasterRecoveryMark::Sealed(s) if s.seq < sealed.seq)
                {
                    Some(other_prefix.clone())
                } else {
                    None
                }
            })
            .collect();
        for other in subsumed {
            self.recovery.marks.remove(&other);
        }
        self.recovery
            .marks
            .insert(prefix.clone(), MasterRecoveryMark::Sealed(sealed.clone()));
        self.recovery.source_converged.remove(prefix);

        let src_slave = SlaveId::new(source_slave);
        let src_ck = CheckoutName::new(source_checkout);
        self.recovery.active_claims.remove(&(src_slave.clone(), src_ck.clone()));
        self.recovery.mark_cleared(
            src_slave,
            src_ck,
            prefix.clone(),
            sealed.epoch_id,
            sealed.seq,
        );

        let entry = RecoveryEntry {
            prefix: prefix.clone(),
            epoch_id: sealed.epoch_id,
            seq: sealed.seq,
            kind: WireRecoveryKind::Sealed {
                sealed_root: sealed.sealed_root,
            },
        };
        self.broadcast_recovery_entry(prefix, |_| entry.clone());
        log::info!(
            "recovery sealed {} epoch={} ({})",
            prefix.as_str(),
            sealed.seq,
            sealed.epoch_id.short_hex()
        );
        Ok(sealed)
    }

    fn broadcast_recovery_entry(
        &mut self,
        prefix: &CanonicalPath,
        build: impl Fn(&SlaveId) -> RecoveryEntry,
    ) {
        let targets: Vec<SlaveId> = self
            .roster
            .by_slave
            .iter()
            .filter(|(_, live)| {
                live.checkouts
                    .values()
                    .any(|central| prefixes_overlap(central, prefix))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for slave_id in targets {
            let entry = build(&slave_id);
            self.roster.push_priority(
                &slave_id,
                ProtocolMessage::RecoveryState {
                    entries: vec![entry],
                },
            );
        }
    }

    pub(super) fn has_pending_overlapping(&self, prefix: &CanonicalPath) -> bool {
        self.pending
            .keys()
            .any(|(_, _, path)| prefixes_overlap(prefix, path))
    }

    fn drop_non_source_pending(
        &mut self,
        prefix: &CanonicalPath,
        source_slave: &SlaveId,
        source_checkout: &CheckoutName,
    ) {
        let source_peer = self.roster.peer_of(source_slave);
        self.pending.retain(|(peer, ck, path), _| {
            if !prefixes_overlap(prefix, path) {
                return true;
            }
            source_peer == Some(*peer) && ck == source_checkout.as_str()
        });
    }

    fn survey_prefix_for_recovery(&mut self, prefix: &CanonicalPath) -> Result<(), MasterError> {
        let root_host = canonical_to_host(&self.central_root, prefix);
        let ck = CheckoutId::master();
        let indexed: BTreeMap<CanonicalPath, FileMetadata> = self
            .store
            .range_meta(&ck, prefix)
            .map_err(MasterError::index)?
            .into_iter()
            .collect();
        let mut live: BTreeMap<CanonicalPath, FileMetadata> = BTreeMap::new();
        if let Some(meta) = collect_path_full(&root_host, indexed.get(prefix))? {
            let is_dir = meta.kind == EntryKind::Dir;
            live.insert(prefix.clone(), meta);
            if is_dir {
                crate::crawl::walk_children(
                    &self.central_root,
                    &CanonicalPath::root(),
                    prefix,
                    true,
                    true,
                    true,
                    |p, err| MasterError::io(p)(err),
                    MasterError::from,
                    |child, host_child| {
                        let Some(meta) = collect_path_full(&host_child, indexed.get(&child))?
                        else {
                            return Ok(false);
                        };
                        let descend = meta.kind == EntryKind::Dir;
                        live.insert(child, meta);
                        Ok(descend)
                    },
                )?;
            }
        }

        let mut rows: Vec<(CanonicalPath, Option<FileMetadata>)> = Vec::new();
        for path in indexed.keys() {
            if live.contains_key(path) {
                continue;
            }
            let host = canonical_to_host(&self.central_root, path);
            if meta::probe_presence(&host).map_err(MasterError::io(&host))? == PathPresence::Gone {
                rows.push((path.clone(), None));
            }
        }
        for (path, found) in &live {
            if indexed.get(path) != Some(found) {
                rows.push((path.clone(), Some(found.clone())));
            }
        }
        if !rows.is_empty() {
            for (path, meta) in &rows {
                if meta.is_some() {
                    self.index_ancestors(path)?;
                }
            }
            let changes: Vec<index::LeafChange<'_>> = rows
                .iter()
                .map(|(path, meta)| index::LeafChange {
                    path,
                    meta: meta.as_ref(),
                    last_synced: index::LastSynced::AdoptLeaf,
                })
                .collect();
            self.write_indexes(changes)?;
        }
        Ok(())
    }

    pub fn start_recovery(
        &mut self,
        req: StartRecoveryRequest,
    ) -> Result<StartRecoveryOutcome, RecoveryControlError> {
        if let Some(token) = &req.token {
            if !valid_token(token) {
                return Err(RecoveryControlError::InvalidToken(token.clone()));
            }
        }
        let Some(acl) = self.cfg.acl_for_id(&req.source_slave) else {
            return Err(RecoveryControlError::UnknownSlave(req.source_slave));
        };
        if !acl.allows_central(&req.prefix) {
            return Err(RecoveryControlError::PrefixNotAllowed {
                slave: req.source_slave,
                prefix: req.prefix.as_str().to_string(),
            });
        }

        let source_slave_id = SlaveId::new(&req.source_slave);
        let source_ck_name = CheckoutName::new(&req.source_checkout);
        if let Some(central) = self
            .roster
            .by_slave
            .get(&source_slave_id)
            .and_then(|live| live.checkouts.get(&source_ck_name))
        {
            if !central.covers(&req.prefix) {
                return Err(RecoveryControlError::CheckoutDoesNotCover {
                    slave: req.source_slave,
                    checkout: req.source_checkout,
                    central: central.as_str().to_string(),
                    prefix: req.prefix.as_str().to_string(),
                });
            }
        }

        let overlapping_active: Vec<CanonicalPath> = self
            .recovery
            .marks
            .iter()
            .filter(|(prefix, mark)| mark.is_recovering() && prefixes_overlap(prefix, &req.prefix))
            .map(|(prefix, _)| prefix.clone())
            .collect();
        if !overlapping_active.is_empty() {
            if !req.replace {
                return Err(RecoveryControlError::OverlappingActive(
                    overlapping_active[0].as_str().to_string(),
                ));
            }
            for old_prefix in overlapping_active {
                let _ = self.abort_recovery(&old_prefix, AbortPolicy::ResumeSteady)?;
            }
        }

        let previous_sealed = match self.recovery.marks.get(&req.prefix) {
            Some(MasterRecoveryMark::Sealed(s)) => Some(s.clone()),
            _ => None,
        };
        let epoch_id = EpochId::random();
        let started_at_unix = unix_now();
        let mark = self
            .store
            .allocate_recovery_mark(&req.prefix, |seq| MasterRecoveryMark::Recovering {
                seq,
                epoch_id,
                source_slave: req.source_slave.clone(),
                source_checkout: req.source_checkout.clone(),
                token: req.token.clone(),
                hold: req.hold,
                writes_applied: 0,
                previous_sealed,
                started_at_unix,
            })
            .map_err(MasterError::index)?;
        let seq = mark.seq();
        self.recovery.marks.insert(req.prefix.clone(), mark);
        self.recovery.source_converged.insert(req.prefix.clone(), false);

        self.drop_non_source_pending(&req.prefix, &source_slave_id, &source_ck_name);

        let source_already_armed = self.roster.by_slave.get(&source_slave_id).is_some_and(|live| {
            live.checkouts
                .get(&source_ck_name)
                .is_some_and(|central| central.covers(&req.prefix))
        }) && self.recovery.claim_matches(
            &source_slave_id,
            &source_ck_name,
            &req.prefix,
            req.token.as_deref(),
        );
        if source_already_armed {
            self.survey_prefix_for_recovery(&req.prefix)?;
        }

        let prefix = req.prefix.clone();
        let source_checkout_str = req.source_checkout.clone();
        let hold = req.hold;
        self.broadcast_recovery_entry(&prefix, |slave_id| {
            let granted = source_already_armed && slave_id == &source_slave_id;
            RecoveryEntry {
                prefix: prefix.clone(),
                epoch_id,
                seq,
                kind: WireRecoveryKind::Recovering {
                    source_checkout: granted.then(|| source_checkout_str.clone()),
                    hold,
                },
            }
        });

        log::info!(
            "recovery started {} epoch={} ({}) source={}:{} armed={}",
            req.prefix.as_str(),
            seq,
            epoch_id.short_hex(),
            req.source_slave,
            req.source_checkout,
            source_already_armed
        );
        let view = self
            .recovery_status()
            .into_iter()
            .find(|v| v.prefix == req.prefix)
            .expect("inserted recovery view");
        Ok(StartRecoveryOutcome {
            view,
            source_already_armed,
        })
    }

    pub fn request_recovery_preview(
        &mut self,
        prefix: CanonicalPath,
        source_slave: String,
        source_checkout: String,
        token: Option<String>,
    ) -> Result<EpochId, RecoveryControlError> {
        let Some(acl) = self.cfg.acl_for_id(&source_slave) else {
            return Err(RecoveryControlError::UnknownSlave(source_slave));
        };
        if !acl.allows_central(&prefix) {
            return Err(RecoveryControlError::PrefixNotAllowed {
                slave: source_slave,
                prefix: prefix.as_str().to_string(),
            });
        }
        let slave_id = SlaveId::new(&source_slave);
        let ck_name = CheckoutName::new(&source_checkout);
        let connected_covers = self
            .roster
            .by_slave
            .get(&slave_id)
            .and_then(|live| live.checkouts.get(&ck_name))
            .is_some_and(|central| central.covers(&prefix));
        if !connected_covers {
            return Err(RecoveryControlError::SourceNotArmed {
                slave: source_slave,
                checkout: source_checkout,
                prefix: prefix.as_str().to_string(),
            });
        }
        let Some(claim) = self
            .recovery
            .active_claims
            .get(&(slave_id.clone(), ck_name.clone()))
        else {
            return Err(RecoveryControlError::SourceNotArmed {
                slave: source_slave,
                checkout: source_checkout,
                prefix: prefix.as_str().to_string(),
            });
        };
        if claim.prefix != prefix {
            return Err(RecoveryControlError::SourceNotArmed {
                slave: source_slave,
                checkout: source_checkout,
                prefix: prefix.as_str().to_string(),
            });
        }
        if let Some(want) = token.as_deref() {
            if claim.token != want {
                return Err(RecoveryControlError::TokenMismatch {
                    slave: source_slave,
                    checkout: source_checkout,
                });
            }
        }

        self.survey_prefix_for_recovery(&prefix)?;
        let preview_id = EpochId::random();
        self.recovery.pending_previews.insert(
            preview_id,
            PendingPreview {
                prefix: prefix.clone(),
                source_slave: slave_id.clone(),
                source_checkout: ck_name,
            },
        );
        self.roster.push_priority(
            &slave_id,
            ProtocolMessage::RecoveryState {
                entries: vec![RecoveryEntry {
                    prefix,
                    epoch_id: preview_id,
                    seq: 0,
                    kind: WireRecoveryKind::Preview {
                        preview_id,
                        source_checkout,
                    },
                }],
            },
        );
        Ok(preview_id)
    }

    pub fn take_recovery_preview(&mut self, preview_id: EpochId) -> Option<RecoveryPreview> {
        self.recovery.completed_previews.remove(&preview_id)
    }

    pub fn finish_recovery(
        &mut self,
        prefix: &CanonicalPath,
    ) -> Result<MasterRecoveryView, RecoveryControlError> {
        let Some(MasterRecoveryMark::Recovering { .. }) = self.recovery.marks.get(prefix) else {
            return Err(RecoveryControlError::NotRecovering(
                prefix.as_str().to_string(),
            ));
        };
        if self.has_pending_overlapping(prefix) {
            return Err(RecoveryControlError::NotConverged {
                prefix: prefix.as_str().to_string(),
                reason: "pending bulk transfers still in flight".into(),
            });
        }
        if self.overlaps_wipe(prefix) {
            return Err(RecoveryControlError::NotConverged {
                prefix: prefix.as_str().to_string(),
                reason: "directory deletes still reclaiming".into(),
            });
        }
        if !self
            .recovery
            .source_converged
            .get(prefix)
            .copied()
            .unwrap_or(false)
        {
            return Err(RecoveryControlError::NotConverged {
                prefix: prefix.as_str().to_string(),
                reason: "authoritative slave root does not match central yet".into(),
            });
        }
        let sealed_root = index::subtree_root_opt(&self.store, &CheckoutId::master(), prefix)
            .map_err(MasterError::index)?;
        self.seal_active_recovery(prefix, sealed_root)?;
        Ok(self
            .recovery_status()
            .into_iter()
            .find(|v| &v.prefix == prefix)
            .expect("sealed recovery view"))
    }

    pub fn abort_recovery(
        &mut self,
        prefix: &CanonicalPath,
        policy: AbortPolicy,
    ) -> Result<String, RecoveryControlError> {
        let Some(MasterRecoveryMark::Recovering {
            seq,
            epoch_id,
            writes_applied,
            previous_sealed,
            ..
        }) = self.recovery.marks.get(prefix).cloned()
        else {
            if matches!(
                self.store.restore_mark(prefix).map_err(MasterError::index)?,
                Some(crate::storage::RestoreMark::Replacing { .. })
            ) {
                self.store
                    .delete_restore_mark(prefix)
                    .map_err(MasterError::index)?;
                return Ok(format!(
                    "cleared interrupted legacy restore mark on {}",
                    prefix.as_str()
                ));
            }
            return Err(RecoveryControlError::NotRecovering(
                prefix.as_str().to_string(),
            ));
        };

        if writes_applied > 0 && policy == AbortPolicy::CleanOnly {
            return Err(RecoveryControlError::PartialAbortNeedsPolicy {
                prefix: prefix.as_str().to_string(),
                writes: writes_applied,
            });
        }

        self.pending.retain(|_, row| {
            !matches!(&row.extra.recovery_epoch, Some((_, id)) if *id == epoch_id)
        });
        self.recovery.source_converged.remove(prefix);

        if writes_applied > 0 && policy == AbortPolicy::SealPartial {
            let sealed_root = index::subtree_root_opt(&self.store, &CheckoutId::master(), prefix)
                .map_err(MasterError::index)?;
            let sealed = SealedEpoch {
                seq,
                epoch_id,
                sealed_root,
                sealed_at_unix: unix_now(),
            };
            self.store
                .seal_recovery_epoch(prefix, &sealed, None)
                .map_err(MasterError::index)?;
            self.recovery
                .marks
                .insert(prefix.clone(), MasterRecoveryMark::Sealed(sealed.clone()));
            let abort_entry = RecoveryEntry {
                prefix: prefix.clone(),
                epoch_id,
                seq,
                kind: WireRecoveryKind::Aborted,
            };
            let sealed_entry = RecoveryEntry {
                prefix: prefix.clone(),
                epoch_id,
                seq,
                kind: WireRecoveryKind::Sealed { sealed_root },
            };
            let targets: Vec<SlaveId> = self
                .roster
                .by_slave
                .iter()
                .filter(|(_, live)| {
                    live.checkouts
                        .values()
                        .any(|central| prefixes_overlap(central, prefix))
                })
                .map(|(id, _)| id.clone())
                .collect();
            for slave_id in targets {
                self.roster.push_priority(
                    &slave_id,
                    ProtocolMessage::RecoveryState {
                        entries: vec![abort_entry.clone(), sealed_entry.clone()],
                    },
                );
            }
            log::warn!(
                "recovery aborted with --seal-partial {} epoch={} ({writes_applied} writes)",
                prefix.as_str(),
                seq
            );
            return Ok(format!(
                "sealed partial recovery on {} at epoch {} ({writes_applied} writes applied)",
                prefix.as_str(),
                seq
            ));
        }

        match previous_sealed {
            Some(prev) => {
                self.store
                    .put_recovery_mark(prefix, &MasterRecoveryMark::Sealed(prev.clone()))
                    .map_err(MasterError::index)?;
                self.recovery
                    .marks
                    .insert(prefix.clone(), MasterRecoveryMark::Sealed(prev.clone()));
                let abort_entry = RecoveryEntry {
                    prefix: prefix.clone(),
                    epoch_id,
                    seq,
                    kind: WireRecoveryKind::Aborted,
                };
                let restore_prev = RecoveryEntry {
                    prefix: prefix.clone(),
                    epoch_id: prev.epoch_id,
                    seq: prev.seq,
                    kind: WireRecoveryKind::Sealed {
                        sealed_root: prev.sealed_root,
                    },
                };
                let targets: Vec<SlaveId> = self
                    .roster
                    .by_slave
                    .iter()
                    .filter(|(_, live)| {
                        live.checkouts
                            .values()
                            .any(|central| prefixes_overlap(central, prefix))
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for slave_id in targets {
                    self.roster.push_priority(
                        &slave_id,
                        ProtocolMessage::RecoveryState {
                            entries: vec![abort_entry.clone(), restore_prev.clone()],
                        },
                    );
                }
            }
            None => {
                self.store
                    .delete_recovery_mark(prefix)
                    .map_err(MasterError::index)?;
                self.recovery.marks.remove(prefix);
                let abort_entry = RecoveryEntry {
                    prefix: prefix.clone(),
                    epoch_id,
                    seq,
                    kind: WireRecoveryKind::Aborted,
                };
                self.broadcast_recovery_entry(prefix, |_| abort_entry.clone());
            }
        }
        log::info!(
            "recovery aborted {} epoch={} writes_applied={}",
            prefix.as_str(),
            seq,
            writes_applied
        );
        Ok(format!(
            "aborted recovery on {} (epoch {}, {} writes applied)",
            prefix.as_str(),
            seq,
            writes_applied
        ))
    }

    pub fn recovery_status(&self) -> Vec<MasterRecoveryView> {
        let persisted_slaves = self.store.list_slave_epochs().unwrap_or_default();
        let mut out = Vec::with_capacity(self.recovery.marks.len());
        for (prefix, mark) in &self.recovery.marks {
            let pending_bulks = self
                .pending
                .keys()
                .filter(|(_, _, path)| prefixes_overlap(prefix, path))
                .count();
            let active_wipes = self
                .wipes
                .paths
                .iter()
                .filter(|wipe| prefixes_overlap(prefix, wipe))
                .count();
            let (seq, epoch_id, phase, source_slave, source_checkout, hold, writes_applied) =
                match mark {
                    MasterRecoveryMark::Recovering {
                        seq,
                        epoch_id,
                        source_slave,
                        source_checkout,
                        token,
                        hold,
                        writes_applied,
                        ..
                    } => {
                        let s_id = SlaveId::new(source_slave.as_str());
                        let s_ck = CheckoutName::new(source_checkout.as_str());
                        let armed = self.roster.by_slave.contains_key(&s_id)
                            && self.recovery.claim_matches(
                                &s_id,
                                &s_ck,
                                prefix,
                                token.as_deref(),
                            );
                        let converged = self
                            .recovery
                            .source_converged
                            .get(prefix)
                            .copied()
                            .unwrap_or(false)
                            && pending_bulks == 0
                            && active_wipes == 0;
                        let phase = if !armed {
                            RecoveryPhaseView::WaitingForSource
                        } else if converged {
                            RecoveryPhaseView::Converged
                        } else {
                            RecoveryPhaseView::Syncing
                        };
                        (
                            *seq,
                            *epoch_id,
                            phase,
                            Some(source_slave.clone()),
                            Some(source_checkout.clone()),
                            *hold,
                            *writes_applied,
                        )
                    }
                    MasterRecoveryMark::Sealed(s) => (
                        s.seq,
                        s.epoch_id,
                        RecoveryPhaseView::Sealed,
                        None,
                        None,
                        false,
                        0,
                    ),
                };

            let mut slaves = Vec::new();
            for acl in self.cfg.slaves() {
                let covers_any = acl
                    .allowed_prefixes()
                    .iter()
                    .any(|allowed| prefixes_overlap(allowed, prefix));
                if !covers_any {
                    continue;
                }
                let sid = SlaveId::new(acl.id());
                let live = self.roster.by_slave.get(&sid);
                let connected = live.is_some();
                let is_source = source_slave.as_deref() == Some(acl.id());
                let role = if is_source { "source" } else { "follower" }.to_string();

                let mut cleared_seq = persisted_slaves
                    .iter()
                    .filter(|(s, _, p, _)| s == acl.id() && p == prefix)
                    .map(|(_, _, _, rec)| rec.seq)
                    .max();
                let mut quarantined = false;
                let mut all_overlapping_cleared = false;
                let mut has_overlapping_checkout = false;

                if let Some(live) = live {
                    all_overlapping_cleared = true;
                    for (ck, central) in &live.checkouts {
                        if !prefixes_overlap(central, prefix) {
                            continue;
                        }
                        has_overlapping_checkout = true;
                        let key = (sid.clone(), ck.clone());
                        if self
                            .recovery
                            .session_quarantined
                            .get(&key)
                            .is_some_and(|set| set.contains(prefix))
                        {
                            quarantined = true;
                        }
                        if let Some(rec) = self
                            .recovery
                            .session_cleared
                            .get(&key)
                            .and_then(|map| map.get(prefix))
                        {
                            cleared_seq = Some(cleared_seq.map_or(rec.1, |c| c.max(rec.1)));
                        }
                        if !self
                            .recovery
                            .is_cleared(&sid, ck, prefix, epoch_id, seq)
                        {
                            all_overlapping_cleared = false;
                        }
                    }
                }

                let state = if is_source {
                    match phase {
                        RecoveryPhaseView::WaitingForSource => {
                            if connected {
                                "connected (waiting for `recover push`)".into()
                            } else {
                                "offline (waiting for source)".into()
                            }
                        }
                        RecoveryPhaseView::Converged => "converged (held)".into(),
                        _ => "pushing".into(),
                    }
                } else if !connected {
                    if cleared_seq == Some(seq) && matches!(mark, MasterRecoveryMark::Sealed(_)) {
                        "offline (converged)".into()
                    } else {
                        "offline (fenced on reconnect)".into()
                    }
                } else if !has_overlapping_checkout {
                    "connected (no overlapping checkout)".into()
                } else if quarantined {
                    "quarantined (non-empty fresh checkout; run `recover adopt-central`)".into()
                } else if matches!(mark, MasterRecoveryMark::Recovering { .. }) {
                    "fenced (receiving fanout)".into()
                } else if all_overlapping_cleared {
                    "converged".into()
                } else {
                    "converging (fenced)".into()
                };

                slaves.push(SlaveConvergenceView {
                    slave_id: acl.id().to_string(),
                    connected,
                    role,
                    state,
                    cleared_seq,
                    quarantined,
                });
            }
            slaves.sort_by(|a, b| a.slave_id.cmp(&b.slave_id));

            out.push(MasterRecoveryView {
                prefix: prefix.clone(),
                seq,
                epoch_id,
                phase,
                source_slave,
                source_checkout,
                hold,
                writes_applied,
                pending_bulks,
                active_wipes,
                slaves,
            });
        }
        out
    }

    pub fn active_recovery_summary(&self) -> Option<String> {
        self.recovery.active_recovery_summary()
    }
}

enum RecoveryDeleteClass {
    Reply(ProtocolMessage),
    Accepted {
        recovery_prefix: CanonicalPath,
        path: CanonicalPath,
        previous: FileMetadata,
        accept: ProtocolMessage,
        origin: Origin,
    },
}

fn collect_path_full(
    host: &Path,
    previous: Option<&FileMetadata>,
) -> Result<Option<FileMetadata>, MasterError> {
    match meta::inspect_for_hash(host, previous).map_err(MasterError::io(host))? {
        Inspected::Ready(meta) => Ok(Some(meta)),
        Inspected::NeedHash(p) => meta::collect_from_path(&p).map_err(MasterError::io(&p)),
        Inspected::Absent | Inspected::Skipped => Ok(None),
    }
}
