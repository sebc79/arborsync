use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::time::{Duration, Instant};

use crate::bottleneck::{Bottleneck, Gauge, Hint, Wait, verdict};
use crate::protocol::ProtocolMessage;

/// A gauge is believable for three status periods. A slave that has gone quiet
/// for longer is `unobserved`, not "still parked".
const GAUGE_PERIODS: u32 = 3;
/// Staleness still needs a window when status logging is off, because a gauge
/// arrives on the slave's period, not ours.
const DEFAULT_STATUS_PERIOD: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    pub dir_list: u64,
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
            + self.dir_list
            + self.root
            + self.local
            + self.rescan
            + self.flushed
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queues {
    pub outbox: usize,
    pub pending: usize,
    pub pending_pulls: usize,
    pub pending_renames: usize,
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
            pending_pulls: 0,
            pending_renames: 0,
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
            || (self.pending_pulls > 0 && flow.dir_list == 0 && flow.in_msgs == 0)
            || (self.pending_renames > 0 && flow.cas_accept == 0 && flow.cas_reject == 0)
    }

    fn add_assign(&mut self, other: &Self) {
        self.outbox += other.outbox;
        self.pending += other.pending;
        self.pending_pulls += other.pending_pulls;
        self.pending_renames += other.pending_renames;
        self.writable = self.writable && other.writable;
        self.fanout_dropped += other.fanout_dropped;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastError {
    pub reason: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerLive {
    pub slave_id: String,
    pub checkouts: usize,
    pub queues: Queues,
    pub waits: Vec<Wait>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlavePeerStatus {
    pub slave_id: String,
    pub connected: bool,
    pub checkouts: usize,
    pub health: Health,
    pub bottleneck: Bottleneck,
    pub hint: Hint,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterStatus {
    pub health: Health,
    pub bottleneck: Bottleneck,
    pub connected: usize,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
    pub recovery: Option<String>,
    pub slaves: Vec<SlavePeerStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlaveStatus {
    pub health: Health,
    pub bottleneck: Bottleneck,
    pub connected: bool,
    pub flow: Flow,
    pub queues: Queues,
    pub last_error: Option<LastError>,
    pub recovery: Option<String>,
}

fn peer_line(found: Bottleneck, hint: Hint, slave_id: &str) -> Bottleneck {
    match found {
        Bottleneck::None if hint != Hint::Fresh => Bottleneck::Unobserved {
            peer: slave_id.to_string(),
        },
        found => found,
    }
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

#[derive(Default)]
struct PeerAcc {
    flow: Flow,
    last_error: Option<LastError>,
}

struct Heard {
    gauge: Gauge,
    at: Instant,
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

impl SampleMark {
    fn take_delta(
        &mut self,
        cur_flow: &Flow,
        cur_err: &Option<ErrorRun>,
    ) -> (Flow, Option<LastError>) {
        let flow = flow_since(cur_flow, &self.flow);
        let err = error_since(cur_err, &self.error);
        self.flow = cur_flow.clone();
        self.error = cur_err.clone();
        (flow, err)
    }
}

#[derive(Default)]
pub struct StatusLedger {
    aggregate: Flow,
    last_error: Option<ErrorRun>,
    next_error_gen: u64,
    by_slave: HashMap<String, PeerAcc>,
    gauges: HashMap<String, Heard>,
    log_mark: SampleMark,
    report_mark: SampleMark,
}

impl StatusLedger {
    pub fn inbound(&mut self, slave: Option<&str>, msg: &ProtocolMessage) {
        self.record_msg(slave, true, msg);
    }

    pub fn outbound(&mut self, slave: Option<&str>, msg: &ProtocolMessage) {
        self.record_msg(slave, false, msg);
    }

    fn record_msg(&mut self, slave: Option<&str>, inbound: bool, msg: &ProtocolMessage) {
        self.touch(slave, |flow| {
            if inbound {
                flow.in_msgs += 1;
            } else {
                flow.out_msgs += 1;
            }
            note_kind(flow, msg);
        });
        if let Some(reason) = error_reason(msg) {
            self.error(slave, reason);
        }
    }

    pub fn flushed(&mut self, slave: Option<&str>, n: u64) {
        if n == 0 {
            return;
        }
        self.touch(slave, |flow| flow.flushed += n);
    }

    pub fn fanout_dropped(&mut self, slave: Option<&str>, n: u64) {
        if n == 0 {
            return;
        }
        self.touch(slave, |flow| flow.fanout_dropped += n);
    }

    pub fn local(&mut self, slave: Option<&str>) {
        self.touch(slave, |flow| flow.local += 1);
    }

    pub fn rescan(&mut self, slave: Option<&str>) {
        self.touch(slave, |flow| flow.rescan += 1);
    }

    pub fn bulk_in(&mut self, slave: Option<&str>, bytes: u64) {
        self.touch(slave, |flow| {
            flow.bulk_in += 1;
            flow.bytes_in += bytes;
        });
    }

    pub fn bulk_out(&mut self, slave: Option<&str>, bytes: u64) {
        self.touch(slave, |flow| {
            flow.bulk_out += 1;
            flow.bytes_out += bytes;
        });
    }

    pub fn apply_ok(&mut self, slave: Option<&str>) {
        self.touch(slave, |flow| flow.apply_ok += 1);
    }

    pub fn apply_fail(&mut self, slave: Option<&str>) {
        self.touch(slave, |flow| flow.apply_fail += 1);
    }

    pub fn error(&mut self, slave: Option<&str>, reason: impl Into<String>) {
        let reason = sanitize_reason(&reason.into());
        bump_error_run(&mut self.last_error, &mut self.next_error_gen, &reason);
        if let Some(id) = slave {
            if let Some(acc) = self.by_slave.get_mut(id) {
                bump_error(&mut acc.last_error, &reason);
            } else {
                let mut acc = PeerAcc::default();
                bump_error(&mut acc.last_error, &reason);
                self.by_slave.insert(id.to_string(), acc);
            }
        }
    }

    pub fn observe_gauge(&mut self, slave: &str, gauge: Gauge, now: Instant) {
        match self.gauges.get_mut(slave) {
            Some(heard) if gauge.seq <= heard.gauge.seq => {}
            Some(heard) => *heard = Heard { gauge, at: now },
            None => {
                self.gauges
                    .insert(slave.to_string(), Heard { gauge, at: now });
            }
        }
    }

    /// A gauge describes a session. The next one restarts its sequence at zero,
    /// so keeping this one would silence the new session.
    pub fn forget_gauge(&mut self, slave: &str) {
        self.gauges.remove(slave);
    }

    /// A fresh gauge that names no fulfill work. Stale and absent gauges are
    /// not idle: the peer may still be sending.
    pub fn peer_idle_fulfill(
        &self,
        slave: &str,
        now: Instant,
        status_interval_seconds: u64,
    ) -> bool {
        let Some(heard) = self.gauges.get(slave) else {
            return false;
        };
        if now.saturating_duration_since(heard.at) > gauge_window(status_interval_seconds) {
            return false;
        }
        heard.gauge.stage.is_none() && heard.gauge.sending == 0 && heard.gauge.parked == 0
    }

    pub fn take_master(
        &mut self,
        live: Vec<PeerLive>,
        extra_waits: Vec<Wait>,
        status_interval_seconds: u64,
    ) -> MasterStatus {
        let now = Instant::now();
        let stale_after = gauge_window(status_interval_seconds);
        let flow = std::mem::take(&mut self.aggregate);
        let last_error = self.last_error.take().map(|run| run.error);
        self.log_mark = SampleMark::default();
        self.report_mark = SampleMark::default();
        let mut accs = std::mem::take(&mut self.by_slave);
        let mut slaves = Vec::new();
        let mut queues = Queues::default();
        let mut all_waits = extra_waits;

        for peer in live {
            let acc = accs.remove(&peer.slave_id).unwrap_or_default();
            let (hint, heard) = self.heard(&peer.slave_id, now, stale_after);
            let mut waits = peer.waits;
            waits.extend(heard);
            let bottleneck = peer_line(verdict(&waits, now), hint, &peer.slave_id);
            all_waits.extend(waits);
            let mut peer_queues = peer.queues;
            peer_queues.fanout_dropped = acc.flow.fanout_dropped;
            queues.add_assign(&peer_queues);
            slaves.push(slave_peer_status(
                peer.slave_id,
                true,
                peer.checkouts,
                peer_queues,
                acc,
                bottleneck,
                hint,
            ));
        }

        for (slave_id, acc) in accs {
            let peer_queues = Queues {
                fanout_dropped: acc.flow.fanout_dropped,
                ..Queues::default()
            };
            queues.add_assign(&peer_queues);
            slaves.push(slave_peer_status(
                slave_id,
                false,
                0,
                peer_queues,
                acc,
                Bottleneck::None,
                Hint::Absent,
            ));
        }

        slaves.sort_by(|a, b| a.slave_id.cmp(&b.slave_id));
        let error_count = last_error.as_ref().map_or(0, |e| e.count);
        MasterStatus {
            health: classify(&flow, &queues, error_count),
            bottleneck: verdict(&all_waits, now),
            connected: slaves.iter().filter(|s| s.connected).count(),
            flow,
            queues,
            last_error,
            recovery: None,
            slaves,
        }
    }

    pub fn take_slave(&mut self, connected: bool, queues: Queues, waits: &[Wait]) -> SlaveStatus {
        let (flow, last_error) = self.log_mark.take_delta(&self.aggregate, &self.last_error);
        let error_count = last_error.as_ref().map_or(0, |e| e.count);
        SlaveStatus {
            health: classify(&flow, &queues, error_count),
            bottleneck: verdict(waits, Instant::now()),
            connected,
            flow,
            queues,
            last_error,
            recovery: None,
        }
    }

    pub fn report_delta(&mut self) -> (Flow, u64) {
        let (flow, last_error) = self
            .report_mark
            .take_delta(&self.aggregate, &self.last_error);
        (flow, last_error.map_or(0, |e| e.count))
    }

    fn heard(&self, slave: &str, now: Instant, stale_after: Duration) -> (Hint, Option<Wait>) {
        let Some(heard) = self.gauges.get(slave) else {
            return (Hint::Absent, None);
        };
        if now.saturating_duration_since(heard.at) > stale_after {
            return (Hint::Stale, None);
        }
        (Hint::Fresh, heard.gauge.wait(slave, heard.at, now))
    }

    fn touch(&mut self, slave: Option<&str>, f: impl Fn(&mut Flow)) {
        f(&mut self.aggregate);
        if let Some(id) = slave {
            if let Some(acc) = self.by_slave.get_mut(id) {
                f(&mut acc.flow);
            } else {
                let mut acc = PeerAcc::default();
                f(&mut acc.flow);
                self.by_slave.insert(id.to_string(), acc);
            }
        }
    }
}

impl MasterStatus {
    pub fn lines(&self, period_secs: u64) -> Vec<String> {
        let mut header = format!(
            "status {period_secs}s health={} {} connected={} {}",
            self.health.as_str(),
            self.bottleneck.field(),
            self.connected,
            status_tail(&self.flow, &self.queues, true, &self.last_error),
        );
        if let Some(recovery) = &self.recovery {
            let _ = write!(header, " recovery={recovery}");
        }
        let mut out = vec![header];
        for slave in &self.slaves {
            out.push(format!(
                "status slave={} health={} {} hint={} connected={} checkouts={} {}",
                slave.slave_id,
                slave.health.as_str(),
                slave.bottleneck.peer_field(),
                slave.hint.as_str(),
                slave.connected,
                slave.checkouts,
                status_tail(&slave.flow, &slave.queues, true, &slave.last_error),
            ));
        }
        out
    }
}

impl SlaveStatus {
    pub fn gauge(&self, seq: u32) -> Gauge {
        let (stage, age_ms, depth) = match &self.bottleneck {
            Bottleneck::At {
                stage, age, depth, ..
            } => (
                Some(*stage),
                u32::try_from(age.as_millis()).unwrap_or(u32::MAX),
                u32::try_from(*depth).unwrap_or(u32::MAX),
            ),
            Bottleneck::None | Bottleneck::Unobserved { .. } => (None, 0, 0),
        };
        Gauge {
            seq,
            stage,
            age_ms,
            depth,
            parked: u16::try_from(self.queues.parked).unwrap_or(u16::MAX),
            sending: u16::try_from(self.queues.sending).unwrap_or(u16::MAX),
            pending: u32::try_from(self.queues.pending).unwrap_or(u32::MAX),
        }
    }

    pub fn line(&self, period_secs: u64) -> String {
        let mut s = format!(
            "status {period_secs}s health={} {} connected={} {}",
            self.health.as_str(),
            self.bottleneck.peer_field(),
            self.connected,
            status_tail(&self.flow, &self.queues, false, &self.last_error),
        );
        if let Some(recovery) = &self.recovery {
            let _ = write!(s, " recovery={recovery}");
        }
        s
    }
}

impl fmt::Display for MasterStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.lines(0).join("\n"))
    }
}

impl fmt::Display for SlaveStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.line(0))
    }
}

fn slave_peer_status(
    slave_id: String,
    connected: bool,
    checkouts: usize,
    queues: Queues,
    acc: PeerAcc,
    bottleneck: Bottleneck,
    hint: Hint,
) -> SlavePeerStatus {
    let error_count = acc.last_error.as_ref().map_or(0, |e| e.count);
    SlavePeerStatus {
        health: classify(&acc.flow, &queues, error_count),
        slave_id,
        connected,
        checkouts,
        bottleneck,
        hint,
        flow: acc.flow,
        queues,
        last_error: acc.last_error,
    }
}

fn flow_since(current: &Flow, mark: &Flow) -> Flow {
    macro_rules! delta {
        ($($field:ident),* $(,)?) => {
            Flow { $($field: current.$field.saturating_sub(mark.$field)),* }
        };
    }
    delta!(
        in_msgs, out_msgs, cas_accept, cas_reject, apply_ok, apply_fail, bulk_in, bulk_out,
        bytes_in, bytes_out, root, dir_list, local, rescan, flushed, fanout_dropped,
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

fn gauge_window(status_interval_seconds: u64) -> Duration {
    let period = match status_interval_seconds {
        0 => DEFAULT_STATUS_PERIOD,
        seconds => Duration::from_secs(seconds),
    };
    period * GAUGE_PERIODS
}

fn note_kind(flow: &mut Flow, msg: &ProtocolMessage) {
    match msg {
        ProtocolMessage::CasAccept { .. } => flow.cas_accept += 1,
        ProtocolMessage::CasReject { .. } => flow.cas_reject += 1,
        ProtocolMessage::RootReport { .. }
        | ProtocolMessage::RootAck { .. }
        | ProtocolMessage::RecoveryRootReport { .. } => flow.root += 1,
        ProtocolMessage::DirListRequest { .. } | ProtocolMessage::DirListResponse { .. } => {
            flow.dir_list += 1
        }
        _ => {}
    }
}

fn error_reason(msg: &ProtocolMessage) -> Option<String> {
    match msg {
        ProtocolMessage::CasReject { path, .. } => Some(format!("cas_reject:{}", path.as_str())),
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
                error: LastError {
                    reason: reason.to_string(),
                    count: 1,
                },
            });
        }
    }
}

fn bump_error(slot: &mut Option<LastError>, reason: &str) {
    match slot {
        Some(existing) if existing.reason == reason => existing.count += 1,
        _ => {
            *slot = Some(LastError {
                reason: reason.to_string(),
                count: 1,
            });
        }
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

fn status_tail(flow: &Flow, queues: &Queues, master: bool, error: &Option<LastError>) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "in={} out={} cas_ok={} cas_rej={} apply_ok={} apply_fail={} bulk_in={} bulk_out={} bytes_in={} bytes_out={} dir_list={} root={} local={} rescan={} flushed={} ",
        flow.in_msgs,
        flow.out_msgs,
        flow.cas_accept,
        flow.cas_reject,
        flow.apply_ok,
        flow.apply_fail,
        flow.bulk_in,
        flow.bulk_out,
        flow.bytes_in,
        flow.bytes_out,
        flow.dir_list,
        flow.root,
        flow.local,
        flow.rescan,
        flow.flushed,
    );
    if master {
        let _ = write!(
            s,
            "pending={} outbox={} writable={} fanout_dropped={} ",
            queues.pending, queues.outbox, queues.writable, queues.fanout_dropped
        );
    } else {
        let _ = write!(
            s,
            "pending={} pending_pulls={} pending_renames={} parked={} sending={} work={} ",
            queues.pending,
            queues.pending_pulls,
            queues.pending_renames,
            queues.parked,
            queues.sending,
            queues.work,
        );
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

        // First window: A happens twice.
        ledger.error(None, "err_a");
        ledger.error(None, "err_a");
        let s1 = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(
            s1.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 2,
            })
        );
        let (_, r1) = ledger.report_delta();
        assert_eq!(r1, 2);

        // No new errors -> neither log nor report sees an error.
        let s_idle = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(s_idle.last_error, None);
        let (_, r_idle) = ledger.report_delta();
        assert_eq!(r_idle, 0);

        // Second window: B then A (even with lower count than previous A!).
        ledger.error(None, "err_b");
        ledger.error(None, "err_a");
        let s2 = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(
            s2.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );
        assert_eq!(s2.health, Health::Failed);
        let (_, r2) = ledger.report_delta();
        assert_eq!(r2, 1);

        // Third window: A continues in the same run -> reports delta of 1, not 2.
        ledger.error(None, "err_a");
        let s3 = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(
            s3.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );

        // Fourth window: B -> A with count == 1 matching the previous count == 1.
        ledger.error(None, "err_b");
        ledger.error(None, "err_a");
        let s4 = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(
            s4.last_error,
            Some(LastError {
                reason: "err_a".into(),
                count: 1,
            })
        );
        let s5 = ledger.take_slave(true, Queues::default(), &[]);
        assert_eq!(s5.last_error, None);
    }
}
