use std::collections::HashMap;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::protocol::{ProtocolMessage, TransferOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Idle,
    Busy,
    Stuck,
    Failed,
}

impl Health {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Busy => "busy",
            Self::Stuck => "stuck",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub in_msgs: u64,
    pub out_msgs: u64,
    pub cas_accept: u64,
    pub cas_reject: u64,
    pub apply_ok: u64,
    pub apply_fail: u64,
    pub bulk_in: u64,
    pub bulk_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub root: u64,
    pub changes: u64,
    pub local: u64,
    pub rescan: u64,
    pub flushed: u64,
    pub fanout_dropped: u64,
}

impl Flow {
    pub fn advancing(&self) -> u64 {
        self.cas_accept
            + self.apply_ok
            + self.bulk_in
            + self.bulk_out
            + self.changes
            + self.root
            + self.local
            + self.rescan
            + self.flushed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queues {
    pub outbox: usize,
    pub pending: usize,
    pub parked: usize,
    pub sending: usize,
    pub work: usize,
    pub writable: bool,
    pub fanout_dropped: u64,
}

impl Default for Queues {
    fn default() -> Self {
        Self {
            outbox: 0,
            pending: 0,
            parked: 0,
            sending: 0,
            work: 0,
            writable: true,
            fanout_dropped: 0,
        }
    }
}

impl Queues {
    pub fn stalled(&self, flow: &Flow) -> bool {
        (self.outbox > 0 && flow.flushed == 0)
            || (self.pending > 0 && flow.bulk_in == 0 && flow.apply_ok == 0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.outbox += other.outbox;
        self.pending += other.pending;
        self.writable = self.writable && other.writable;
        self.fanout_dropped += other.fanout_dropped;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastError {
    pub reason: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCheckoutStatus {
    pub id: String,
    pub synced_seq: u64,
    pub lag: u64,
    pub conflicts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerLive {
    pub slave_id: String,
    pub checkouts: Vec<PeerCheckoutStatus>,
    pub queues: Queues,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlavePeerStatus {
    pub slave_id: String,
    pub connected: bool,
    pub health: Health,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
    pub checkouts: Vec<PeerCheckoutStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskFullStatus { pub dir: String, pub free_bytes: u64, pub needed_bytes: u64, pub since: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CentralDiskFullStatus { pub since: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterDiskFullStatus { pub dir: String, pub free_bytes: u64, pub since: u64 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterStatus {
    pub health: Health,
    pub connected: usize,
    pub master_epoch: u64,
    pub master_seq: u64,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
    pub disk_full: Option<MasterDiskFullStatus>,
    pub storage_failed: Option<String>,
    pub slaves: Vec<SlavePeerStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutStatus {
    pub id: String,
    pub catchup: String,
    pub known_master_seq: u64,
    pub synced_seq: u64,
    pub lag: u64,
    pub dirty: usize,
    pub in_flight_commits: usize,
    pub pending_downloads: usize,
    pub tmp_bytes: u64,
    pub conflicts: u64,
    pub recent_conflicts: Vec<String>,
    pub last_catchup_at: Option<u64>,
    pub held: bool,
    pub disk_full: Option<DiskFullStatus>,
    pub central_disk_full: Option<CentralDiskFullStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaveStatus {
    pub health: Health,
    pub link: String,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
    pub storage_failed: Option<String>,
    pub conflicts: u64,
    pub recent_conflicts: Vec<String>,
    pub checkouts: Vec<CheckoutStatus>,
}

pub fn classify(flow: &Flow, queues: &Queues, error_count: u64) -> Health {
    if queues.stalled(flow) {
        Health::Stuck
    } else if error_count > 0 && flow.advancing() == 0 {
        Health::Failed
    } else if flow.advancing() > 0 {
        Health::Busy
    } else {
        Health::Idle
    }
}

#[derive(Clone, Default)]
struct PeerAcc {
    flow: Flow,
    last_error: Option<LastError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ErrorRun {
    generation: u64,
    error: LastError,
}

#[derive(Clone, Default)]
struct SampleMark {
    flow: Flow,
    error: Option<ErrorRun>,
}

#[derive(Default)]
pub struct StatusLedger {
    aggregate: Flow,
    last_error: Option<ErrorRun>,
    next_error_gen: u64,
    by_slave: HashMap<String, PeerAcc>,
    log_mark: SampleMark,
}

impl StatusLedger {
    pub fn inbound(&mut self, slave: Option<&str>, msg: &ProtocolMessage) { self.record_msg(slave, true, msg); }
    pub fn outbound(&mut self, slave: Option<&str>, msg: &ProtocolMessage) { self.record_msg(slave, false, msg); }

    fn record_msg(&mut self, slave: Option<&str>, inbound: bool, msg: &ProtocolMessage) {
        self.touch(slave, |flow| {
            if inbound { flow.in_msgs += 1; } else { flow.out_msgs += 1; }
            note_kind(flow, msg);
        });
        if let Some(reason) = error_reason(msg) { self.error(slave, reason); }
    }

    pub fn flushed(&mut self, slave: Option<&str>, n: u64) { if n > 0 { self.touch(slave, |f| f.flushed += n); } }
    pub fn local(&mut self, slave: Option<&str>) { self.touch(slave, |f| f.local += 1); }
    pub fn rescan(&mut self, slave: Option<&str>) { self.touch(slave, |f| f.rescan += 1); }
    pub fn bulk_in(&mut self, slave: Option<&str>, bytes: u64) { self.touch(slave, |f| { f.bulk_in += 1; f.bytes_in += bytes; }); }
    pub fn bulk_out(&mut self, slave: Option<&str>, bytes: u64) { self.touch(slave, |f| { f.bulk_out += 1; f.bytes_out += bytes; }); }
    pub fn apply_ok(&mut self, slave: Option<&str>) { self.touch(slave, |f| f.apply_ok += 1); }
    pub fn apply_fail(&mut self, slave: Option<&str>) { self.touch(slave, |f| f.apply_fail += 1); }

    pub fn error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        let reason = sanitize_reason(&reason.into());
        bump_error_run(&mut self.last_error, &mut self.next_error_gen, &reason);
        if let Some(id) = slave { bump_error(&mut self.peer_acc(id).last_error, &reason); }
    }

    pub fn has_error(&self) -> bool { self.last_error.is_some() }

    pub fn snapshot_master(&self, live: Vec<PeerLive>, master_epoch: u64, master_seq: u64) -> MasterStatus {
        let flow = self.aggregate.clone();
        let last_error = self.last_error.as_ref().map(|run| run.error.clone());
        let (mut accs, mut slaves, mut queues) = (self.by_slave.clone(), Vec::new(), Queues::default());
        let mut push = |slave_id, connected, checkouts, mut pq: Queues, acc: PeerAcc| {
            pq.fanout_dropped = acc.flow.fanout_dropped;
            queues.add_assign(&pq);
            let errs = acc.last_error.as_ref().map_or(0, |e| e.count);
            slaves.push(SlavePeerStatus {
                health: classify(&acc.flow, &pq, errs), slave_id, connected,
                flow: acc.flow, queues: pq, last_error: acc.last_error, checkouts,
            });
        };
        for p in live {
            let acc = accs.remove(&p.slave_id).unwrap_or_default();
            push(p.slave_id, true, p.checkouts, p.queues, acc);
        }
        for (id, acc) in accs { push(id, false, Vec::new(), Queues::default(), acc); }
        slaves.sort_by(|a, b| a.slave_id.cmp(&b.slave_id));
        let errs = last_error.as_ref().map_or(0, |e| e.count);
        MasterStatus {
            health: classify(&flow, &queues, errs),
            connected: slaves.iter().filter(|s| s.connected).count(),
            master_epoch, master_seq, flow, queues, last_error, disk_full: None, storage_failed: None, slaves,
        }
    }

    pub fn reset_master(&mut self) {
        self.aggregate = Flow::default();
        self.last_error = None;
        self.by_slave.clear();
        self.log_mark = SampleMark::default();
    }

    pub fn snapshot_slave(&self, connected: bool, link: String, queues: Queues) -> SlaveStatus {
        let flow = flow_since(&self.aggregate, &self.log_mark.flow);
        let last_error = error_since(&self.last_error, &self.log_mark.error)
            .or_else(|| (!connected).then(|| self.last_error.as_ref().map(|r| r.error.clone())).flatten());
        let errs = last_error.as_ref().map_or(0, |e| e.count);
        SlaveStatus {
            health: classify(&flow, &queues, errs), link, flow, queues, last_error,
            storage_failed: None, conflicts: 0, recent_conflicts: Vec::new(), checkouts: Vec::new(),
        }
    }

    pub fn advance_slave_mark(&mut self) {
        self.log_mark.flow = self.aggregate.clone();
        self.log_mark.error = self.last_error.clone();
    }

    fn peer_acc(&mut self, id: &str) -> &mut PeerAcc {
        self.by_slave.entry(id.to_string()).or_default()
    }

    fn touch(&mut self, slave: Option<&str>, f: impl Fn(&mut Flow)) {
        f(&mut self.aggregate);
        if let Some(id) = slave { f(&mut self.peer_acc(id).flow); }
    }
}

impl MasterStatus {
    pub fn storage_failed(reason: String) -> Self {
        Self {
            health: Health::Failed, connected: 0, master_epoch: 0, master_seq: 0,
            flow: Flow::default(), queues: Queues::default(),
            last_error: Some(LastError { reason: sanitize_reason(&reason), count: 1 }),
            disk_full: None, storage_failed: Some(reason), slaves: Vec::new(),
        }
    }

    pub fn lines(&self, period_secs: u64) -> Vec<String> {
        let total_conflicts: u64 = self.slaves.iter().flat_map(|s| &s.checkouts).map(|c| c.conflicts).sum();
        let mut header = format!(
            "status {period_secs}s health={} connected={} master_seq={} master_epoch={:#x} {}",
            self.health.as_str(), self.connected, self.master_seq, self.master_epoch,
            status_tail(&self.flow, &self.queues, true, &self.last_error),
        );
        if total_conflicts > 0 { let _ = write!(header, " conflicts={total_conflicts}"); }
        if let Some(ref d) = self.disk_full { let _ = write!(header, " disk_full={} free_bytes={} since={}", d.dir, d.free_bytes, d.since); }
        if let Some(ref e) = self.storage_failed { let _ = write!(header, " storage_failed={}", sanitize_reason(e)); }
        let mut out = vec![header];
        for slave in &self.slaves {
            let mut line = format!(
                "status slave={} health={} connected={} checkouts={} {}",
                slave.slave_id, slave.health.as_str(), slave.connected, slave.checkouts.len(),
                status_tail(&slave.flow, &slave.queues, true, &slave.last_error),
            );
            let conflicts: u64 = slave.checkouts.iter().map(|c| c.conflicts).sum();
            if conflicts > 0 {
                let _ = write!(line, " conflicts={conflicts}");
                for (i, ck) in slave.checkouts.iter().filter(|c| c.conflicts > 0).enumerate() {
                    let _ = write!(line, "{}{}:{}", if i == 0 { " checkout_conflicts=" } else { "," }, ck.id, ck.conflicts);
                }
            }
            out.push(line);
            for ck in &slave.checkouts {
                let mut l = format!("status slave={} checkout={} synced_seq={} lag={}", slave.slave_id, ck.id, ck.synced_seq, ck.lag);
                if ck.conflicts > 0 { let _ = write!(l, " conflicts={}", ck.conflicts); }
                out.push(l);
            }
        }
        out
    }
}

impl SlaveStatus {
    pub fn storage_failed(reason: String) -> Self {
        Self {
            health: Health::Failed, link: "disconnected".into(), flow: Flow::default(), queues: Queues::default(),
            last_error: Some(LastError { reason: sanitize_reason(&reason), count: 1 }),
            storage_failed: Some(reason), conflicts: 0, recent_conflicts: Vec::new(), checkouts: Vec::new(),
        }
    }

    pub fn line(&self, period_secs: u64) -> String {
        let mut line = format!(
            "status {period_secs}s health={} link={} {}",
            self.health.as_str(), self.link, status_tail(&self.flow, &self.queues, false, &self.last_error),
        );
        if let Some(ref e) = self.storage_failed { let _ = write!(line, " storage_failed={}", sanitize_reason(e)); }
        if self.conflicts > 0 {
            let _ = write!(line, " conflicts={}", self.conflicts);
            if !self.recent_conflicts.is_empty() {
                let _ = write!(line, " recent_conflicts={}", self.recent_conflicts.join(","));
            }
        }
        line
    }

    pub fn lines(&self, period_secs: u64) -> Vec<String> {
        let mut out = vec![self.line(period_secs)];
        for ck in &self.checkouts {
            let mut l = format!(
                "status checkout={} catchup={} synced_seq={} master_seq={} lag={} dirty={} in_flight={} downloads={} tmp_bytes={} held={}",
                ck.id, ck.catchup, ck.synced_seq, ck.known_master_seq, ck.lag,
                ck.dirty, ck.in_flight_commits, ck.pending_downloads, ck.tmp_bytes, ck.held,
            );
            if let Some(ts) = ck.last_catchup_at { let _ = write!(l, " last_catchup_at={ts}"); }
            if ck.conflicts > 0 { let _ = write!(l, " conflicts={}", ck.conflicts); }
            if let Some(ref d) = ck.disk_full { let _ = write!(l, " disk_full={} free_bytes={} needed_bytes={} since={}", d.dir, d.free_bytes, d.needed_bytes, d.since); }
            if let Some(ref c) = ck.central_disk_full { let _ = write!(l, " central_disk_full=true since={}", c.since); }
            out.push(l);
        }
        out
    }
}

impl fmt::Display for MasterStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.lines(0).join("\n")) }
}

impl fmt::Display for SlaveStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.lines(0).join("\n")) }
}

fn flow_since(current: &Flow, mark: &Flow) -> Flow {
    macro_rules! delta {
        ($($field:ident),* $(,)?) => {
            Flow { $($field: current.$field.saturating_sub(mark.$field)),* }
        };
    }
    delta!(
        in_msgs, out_msgs, cas_accept, cas_reject, apply_ok, apply_fail, bulk_in, bulk_out,
        bytes_in, bytes_out, root, changes, local, rescan, flushed, fanout_dropped,
    )
}

fn error_since(current: &Option<ErrorRun>, mark: &Option<ErrorRun>) -> Option<LastError> {
    match (current, mark) {
        (None, _) => None,
        (Some(cur), None) => Some(cur.error.clone()),
        (Some(cur), Some(prev)) if cur.generation == prev.generation => {
            let count = cur.error.count.saturating_sub(prev.error.count);
            (count > 0).then(|| LastError {
                reason: cur.error.reason.clone(),
                count,
            })
        }
        (Some(cur), Some(_)) => Some(cur.error.clone()),
    }
}

fn note_kind(flow: &mut Flow, msg: &ProtocolMessage) {
    match msg {
        ProtocolMessage::TransferResult(res) => match res.outcome {
            TransferOutcome::Accepted(_) => flow.cas_accept += 1,
            TransferOutcome::Rejected(_) => flow.cas_reject += 1,
            TransferOutcome::Failed(_) => {}
        },
        ProtocolMessage::RootReport { .. } | ProtocolMessage::RootAck { .. } => flow.root += 1,
        ProtocolMessage::GetChanges { .. } | ProtocolMessage::ChangesResponse { .. } => {
            flow.changes += 1
        }
        _ => {}
    }
}

fn error_reason(msg: &ProtocolMessage) -> Option<String> {
    match msg {
        ProtocolMessage::TransferResult(res) => match &res.outcome {
            TransferOutcome::Accepted(_) => None,
            TransferOutcome::Rejected(_) => Some(format!("cas_reject:{}", res.path.as_str())),
            TransferOutcome::Failed(f) => Some(format!("error:{}:{}", f.code(), res.path.as_str())),
        },
        ProtocolMessage::SubscribeReject { reason, .. } => {
            Some(format!("subscribe_reject:{reason}"))
        }
        ProtocolMessage::Error { code, message } => Some(format!("error:{code}:{message}")),
        ProtocolMessage::Disconnect { reason } => Some(format!("disconnect:{reason}")),
        _ => None,
    }
}

fn bump_error_run(slot: &mut Option<ErrorRun>, next_gen: &mut u64, reason: &str) {
    match slot {
        Some(existing) if existing.error.reason == reason => existing.error.count += 1,
        _ => {
            *next_gen = next_gen.wrapping_add(1);
            *slot = Some(ErrorRun {
                generation: *next_gen,
                error: LastError { reason: reason.to_string(), count: 1 },
            });
        }
    }
}

fn bump_error(slot: &mut Option<LastError>, reason: &str) {
    match slot {
        Some(existing) if existing.reason == reason => existing.count += 1,
        _ => *slot = Some(LastError { reason: reason.to_string(), count: 1 }),
    }
}

fn sanitize_reason(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join("_")
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .take(160)
        .collect()
}

fn display_error(error: &Option<LastError>) -> String {
    match error {
        Some(err) if err.count > 1 => format!("{}*{}", err.reason, err.count),
        Some(err) => err.reason.clone(),
        None => "-".into(),
    }
}

fn status_tail(f: &Flow, q: &Queues, master: bool, error: &Option<LastError>) -> String {
    let mut s = format!(
        "in={} out={} cas_ok={} cas_rej={} apply_ok={} apply_fail={} bulk_in={} bulk_out={} bytes_in={} bytes_out={} changes={} root={} local={} rescan={} flushed={} ",
        f.in_msgs, f.out_msgs, f.cas_accept, f.cas_reject, f.apply_ok, f.apply_fail,
        f.bulk_in, f.bulk_out, f.bytes_in, f.bytes_out, f.changes, f.root, f.local, f.rescan, f.flushed,
    );
    if master {
        let _ = write!(s, "pending={} outbox={} writable={} fanout_dropped={} ", q.pending, q.outbox, q.writable, q.fanout_dropped);
    } else {
        let _ = write!(s, "pending={} parked={} sending={} work={} ", q.pending, q.parked, q.sending, q.work);
    }
    let _ = write!(s, "last_error={}", display_error(error));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alternating_errors_a_b_a_are_never_dropped() {
        let mut ledger = StatusLedger::default();
        let take = |l: &mut StatusLedger| {
            let s = l.snapshot_slave(true, "connected".into(), Queues::default());
            l.advance_slave_mark();
            s
        };

        ledger.error(None, "err_a");
        ledger.error(None, "err_a");
        let s1 = take(&mut ledger);
        assert_eq!(
            s1.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 2,
            })
        );

        let s_idle = take(&mut ledger);
        assert_eq!(s_idle.last_error, None);

        ledger.error(None, "err_b");
        ledger.error(None, "err_a");
        let s2 = take(&mut ledger);
        assert_eq!(
            s2.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );
        assert_eq!(s2.health, Health::Failed);

        ledger.error(None, "err_a");
        let s3 = take(&mut ledger);
        assert_eq!(
            s3.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );

        ledger.error(None, "err_b");
        ledger.error(None, "err_a");
        let s4 = take(&mut ledger);
        assert_eq!(
            s4.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );
        let s5 = take(&mut ledger);
        assert_eq!(s5.last_error, None);
    }
}
