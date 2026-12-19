//! Session replay: per-flow sequence tracking plus an order state machine that
//! follows every order (and its cancel/replace chain) from New to a terminal
//! state, re-deriving CumQty, LeavesQty and AvgPx from the fills it has seen.

use crate::dict::{Dictionary, Severity};
use crate::msg::RawMessage;
use crate::validate::Validated;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Malformed,
    SeqGap,
    SeqTooLow,
    PossDupResend,
    DuplicateClOrdID,
    UnknownOrigClOrdID,
    StaleOrigClOrdID,
    RequestWhilePending,
    ReplaceBelowCum,
    UnknownOrder,
    DuplicateExecID,
    CumQtyMismatch,
    LeavesQtyMismatch,
    AvgPxMismatch,
    OrderQtyMismatch,
    Overfill,
    OrdStatusMismatch,
    IllegalTransition,
    UnsolicitedResponse,
    Unanswered,
    NoAck,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Malformed => "malformed message",
            Kind::SeqGap => "sequence gap",
            Kind::SeqTooLow => "MsgSeqNum too low (no PossDupFlag)",
            Kind::PossDupResend => "PossDup resend",
            Kind::DuplicateClOrdID => "duplicate ClOrdID",
            Kind::UnknownOrigClOrdID => "unknown OrigClOrdID",
            Kind::StaleOrigClOrdID => "stale OrigClOrdID",
            Kind::RequestWhilePending => "request while another is pending",
            Kind::ReplaceBelowCum => "replace below CumQty",
            Kind::UnknownOrder => "report for unknown order",
            Kind::DuplicateExecID => "duplicate ExecID",
            Kind::CumQtyMismatch => "CumQty arithmetic",
            Kind::LeavesQtyMismatch => "LeavesQty arithmetic",
            Kind::AvgPxMismatch => "AvgPx arithmetic",
            Kind::OrderQtyMismatch => "OrderQty mismatch",
            Kind::Overfill => "overfill",
            Kind::OrdStatusMismatch => "OrdStatus inconsistent",
            Kind::IllegalTransition => "illegal state transition",
            Kind::UnsolicitedResponse => "unsolicited response",
            Kind::Unanswered => "request never answered",
            Kind::NoAck => "order never acknowledged",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tags {
    /// Index into `Replay::gaps` this finding is plausibly explained by.
    pub gap: Option<usize>,
    /// AvgPx equals the unweighted mean of LastPx.
    pub simple_mean: bool,
    /// LeavesQty equals the pre-replace OrderQty minus CumQty.
    pub stale_qty: bool,
    /// The order had a duplicate ExecID earlier.
    pub after_dup: bool,
    /// Validation failure is at the wire level (BodyLength/CheckSum/framing).
    pub wire: bool,
    /// BodyLength off by exactly the non-ASCII byte excess.
    pub multibyte: bool,
    /// The message was cut off in the log file itself.
    pub truncated: bool,
    /// Explained by a truncated (unreadable) message for this order in the log.
    pub log_damage: bool,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Kind,
    pub severity: Severity,
    pub msg: usize,
    pub line: usize,
    pub seq: Option<u64>,
    pub flow: String,
    pub order: Option<usize>,
    pub text: String,
    pub tags: Tags,
}

#[derive(Debug, Clone)]
pub struct Gap {
    pub flow: String,
    pub from: u64,
    pub to: u64,
    pub msg: usize,
    pub line: usize,
    pub missing: BTreeSet<u64>,
    pub finding: usize,
    /// The gap is probably a cut-off log line whose MsgSeqNum was lost.
    pub log_damage: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    PendingNew,
    New,
    Partial,
    Filled,
    Canceled,
    Rejected,
    Expired,
    DoneForDay,
}

impl State {
    pub fn terminal(self) -> bool {
        matches!(self, State::Filled | State::Canceled | State::Rejected | State::Expired | State::DoneForDay)
    }
    pub fn name(self) -> &'static str {
        match self {
            State::PendingNew => "PendingNew",
            State::New => "New",
            State::Partial => "PartiallyFilled",
            State::Filled => "Filled",
            State::Canceled => "Canceled",
            State::Rejected => "Rejected",
            State::Expired => "Expired",
            State::DoneForDay => "DoneForDay",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Pending {
    pub kind: char,
    pub clordid: String,
    pub orig: String,
    pub new_qty: Option<f64>,
    pub msg: usize,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Order {
    pub clordids: Vec<String>,
    pub current: String,
    pub symbol: String,
    pub side: String,
    pub qty: f64,
    pub qty_before_replace: Option<f64>,
    pub cum: f64,
    pub notional: f64,
    pub fill_prices: Vec<f64>,
    pub state: State,
    pub pending: Option<Pending>,
    pub dup_execs: usize,
    pub replaces: usize,
    pub overfilled: bool,
    pub last_exec_msg: Option<usize>,
    pub created_msg: usize,
    pub history: Vec<usize>,
    pub broker_flow: Option<String>,
    /// Last truncated message in the log that belongs to this order.
    pub truncated_msg: Option<usize>,
    /// A cut-off log line already explained a finding on this order: its
    /// history in the log is incomplete from then on.
    pub damaged: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub messages: usize,
    pub by_type: BTreeMap<String, usize>,
    pub malformed: usize,
    pub flows: BTreeSet<String>,
    pub orders: usize,
    pub filled: usize,
    pub canceled: usize,
    pub rejected: usize,
    pub open: usize,
    pub replaced: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Replay {
    pub orders: Vec<Order>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub by_clordid: HashMap<String, usize>,
    pub exec_flows: HashSet<String>,
    pub stats: Stats,
    /// Filled in by the caller from the log scanner.
    pub hygiene: crate::msg::Hygiene,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeqOutcome {
    Apply,
    /// PossDup copy of something already processed.
    Skip,
    /// Fills a hole in an earlier gap (resend after ResendRequest).
    Recovered,
}

const QTY_EPS: f64 = 1e-6;
const PX_EPS: f64 = 5e-5;

fn approx(a: f64, b: f64, eps: f64) -> bool {
    (a - b).abs() <= eps
}

pub fn fmt_num(x: f64) -> String {
    if (x - x.round()).abs() < 1e-9 {
        format!("{}", x.round() as i64)
    } else {
        let s = format!("{x:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

struct Ctx<'a> {
    dict: &'a Dictionary,
    msgs: &'a [RawMessage],
    r: Replay,
    expected: HashMap<String, u64>,
    exec_ids: HashMap<String, (usize, usize)>, // ExecID -> (msg, order)
    /// Most recent truncated message whose MsgSeqNum or CompIDs were lost.
    truncated_noseq: Option<usize>,
    /// Truncated messages that could not be tied to an order.
    unattributed: Vec<usize>,
    /// The log does not start with a Logon: orders may predate it.
    mid_session: bool,
}

impl<'a> Ctx<'a> {
    fn l(&self, tag: u32) -> String {
        self.dict.label(tag)
    }

    /// Was a cut-off log line in the window that could explain this finding?
    fn damaged(&self, kind: Kind, k: usize, order: Option<usize>) -> bool {
        if let Some(o) = order {
            let ord = &self.r.orders[o];
            if ord.damaged || ord.truncated_msg.is_some_and(|t| t < k) {
                return true;
            }
        }
        let mut cuts: Vec<usize> = self.unattributed.clone();
        if let Some(o) = order {
            cuts.extend(self.r.orders[o].truncated_msg);
        }
        match kind {
            Kind::Unanswered | Kind::NoAck => cuts.iter().any(|&t| t > k),
            Kind::UnknownOrder | Kind::UnknownOrigClOrdID => cuts.iter().any(|&t| t < k),
            _ => {
                let after = order.and_then(|o| self.r.orders[o].history.iter().copied().filter(|&h| h < k && !self.msgs[h].truncated).max()).unwrap_or(0);
                cuts.iter().any(|&t| t > after && t <= k)
            }
        }
    }

    fn add(&mut self, kind: Kind, severity: Severity, k: usize, order: Option<usize>, text: String, tags: Tags) -> usize {
        let (mut text, mut tags) = (text, tags);
        let eligible = matches!(
            kind,
            Kind::CumQtyMismatch
                | Kind::LeavesQtyMismatch
                | Kind::AvgPxMismatch
                | Kind::OrderQtyMismatch
                | Kind::Overfill
                | Kind::OrdStatusMismatch
                | Kind::IllegalTransition
                | Kind::UnsolicitedResponse
                | Kind::UnknownOrder
                | Kind::UnknownOrigClOrdID
                | Kind::StaleOrigClOrdID
                | Kind::Unanswered
                | Kind::NoAck
        );
        let real_gap = tags.gap.is_some_and(|g| !self.r.gaps[g].log_damage);
        let signature = tags.simple_mean || tags.stale_qty || tags.after_dup;
        if eligible && !tags.log_damage && !real_gap && !signature && self.damaged(kind, k, order) {
            tags.log_damage = true;
            text.push_str("; a cut-off line in the log affects this order and probably held the missing data");
        }
        if tags.log_damage {
            if let Some(o) = order {
                self.r.orders[o].damaged = true;
            }
        }
        let m = &self.msgs[k];
        let flow = flow_of(m);
        self.r.findings.push(Finding {
            kind,
            severity,
            msg: k,
            line: m.line,
            seq: m.get(34).and_then(|s| s.parse().ok()),
            flow,
            order,
            text,
            tags,
        });
        self.r.findings.len() - 1
    }

    fn lookup(&self, m: &RawMessage) -> Option<usize> {
        m.get(11)
            .and_then(|c| self.r.by_clordid.get(c))
            .or_else(|| m.get(41).and_then(|c| self.r.by_clordid.get(c)))
            .copied()
    }

    fn sequence(&mut self, k: usize) -> SeqOutcome {
        use SeqOutcome::*;
        let m = &self.msgs[k];
        let Some(seq) = m.get(34).and_then(|s| s.parse::<u64>().ok()) else {
            if m.truncated {
                self.truncated_noseq = Some(k);
            }
            return Apply;
        };
        if m.get(49).is_none() || m.get(56).is_none() {
            if m.truncated {
                self.truncated_noseq = Some(k);
            }
            return Apply;
        }
        let flow = flow_of(m);
        let possdup = m.get(43) == Some("Y") || m.get(97) == Some("Y");
        let mt = m.get(35).unwrap_or("");

        // Recovery of a previously missing message.
        if let Some(gi) = self.r.gaps.iter().position(|g| g.flow == flow && g.missing.contains(&seq)) {
            self.r.gaps[gi].missing.remove(&seq);
            if mt == "4" && m.get(123) == Some("Y") {
                if let Some(new) = m.get(36).and_then(|s| s.parse::<u64>().ok()) {
                    let g = &mut self.r.gaps[gi];
                    let fill: Vec<u64> = g.missing.range(seq..new).copied().collect();
                    for s in fill {
                        g.missing.remove(&s);
                    }
                }
            }
            return Recovered;
        }

        let exp = self.expected.get(&flow).copied();
        if mt == "A" && m.get(141) == Some("Y") {
            self.expected.insert(flow, seq + 1);
            return Apply;
        }
        if mt == "4" && m.get(123) != Some("Y") {
            if let Some(new) = m.get(36).and_then(|s| s.parse::<u64>().ok()) {
                self.expected.insert(flow, new);
            }
            return Apply;
        }
        let next = match mt {
            "4" => m.get(36).and_then(|s| s.parse::<u64>().ok()).unwrap_or(seq + 1),
            _ => seq + 1,
        };
        match exp {
            None => {
                self.expected.insert(flow, next);
                Apply
            }
            Some(e) if seq == e => {
                self.expected.insert(flow, next);
                Apply
            }
            Some(e) if seq > e => {
                let n = seq - e;
                let text = format!(
                    "{} jumped from expected {e} to {seq} on {flow}: {n} message(s) missing ({}{})",
                    self.l(34),
                    e,
                    if n > 1 { format!("-{}", seq - 1) } else { String::new() }
                );
                let mut text = text;
                let mut tags = Tags::default();
                if let Some(t) = self.truncated_noseq.take().filter(|t| n == 1 && k - t <= 50) {
                    tags.log_damage = true;
                    text.push_str(&format!("; probably the cut-off line {} whose MsgSeqNum was lost", self.msgs[t].line));
                }
                let log_damage = tags.log_damage;
                let fi = self.add(Kind::SeqGap, Severity::Error, k, None, text, tags);
                let missing = (e..seq).collect();
                self.r.gaps.push(Gap { flow: flow.clone(), from: e, to: seq - 1, msg: k, line: m.line, missing, finding: fi, log_damage });
                let gi = self.r.gaps.len() - 1;
                self.r.findings[fi].tags.gap = Some(gi);
                self.expected.insert(flow, next);
                Apply
            }
            Some(e) => {
                if possdup {
                    let text = format!("{}={seq} re-sent with PossDupFlag (expected {e}); already processed, not applied again", self.l(34));
                    self.add(Kind::PossDupResend, Severity::Info, k, None, text, Tags::default());
                    Skip
                } else {
                    let text = format!(
                        "{}={seq} is lower than expected {e} on {flow} and {} is not set: the counterparty replayed messages as if they were new",
                        self.l(34),
                        self.l(43)
                    );
                    self.add(Kind::SeqTooLow, Severity::Error, k, None, text, Tags::default());
                    Apply
                }
            }
        }
    }

    fn on_new(&mut self, k: usize) {
        let m = &self.msgs[k];
        let Some(cl) = m.get(11).map(str::to_string) else { return };
        if let Some(&o) = self.r.by_clordid.get(&cl) {
            let text = format!("{}={cl} reused by a new order (first used on line {})", self.l(11), self.msgs[self.r.orders[o].created_msg].line);
            self.add(Kind::DuplicateClOrdID, Severity::Error, k, Some(o), text, Tags::default());
            return;
        }
        let order = Order {
            clordids: vec![cl.clone()],
            current: cl.clone(),
            symbol: m.get(55).unwrap_or("").into(),
            side: m.get(54).unwrap_or("").into(),
            qty: num(m, 38).unwrap_or(0.0),
            qty_before_replace: None,
            cum: 0.0,
            notional: 0.0,
            fill_prices: vec![],
            state: State::PendingNew,
            pending: None,
            dup_execs: 0,
            replaces: 0,
            overfilled: false,
            last_exec_msg: None,
            created_msg: k,
            history: vec![k],
            broker_flow: None,
            truncated_msg: None,
            damaged: false,
        };
        self.r.orders.push(order);
        self.r.by_clordid.insert(cl, self.r.orders.len() - 1);
    }

    fn on_request(&mut self, k: usize, kind: char) {
        let m = &self.msgs[k];
        let what = if kind == 'G' { "OrderCancelReplaceRequest" } else { "OrderCancelRequest" };
        let (Some(cl), Some(orig)) = (m.get(11).map(str::to_string), m.get(41).map(str::to_string)) else { return };
        let Some(&o) = self.r.by_clordid.get(&orig) else {
            let text = format!("{what} {}={orig} does not match any order sent in this session", self.l(41));
            self.add(Kind::UnknownOrigClOrdID, Severity::Error, k, None, text, Tags::default());
            return;
        };
        self.r.orders[o].history.push(k);
        let cur = self.r.orders[o].current.clone();
        if orig != cur {
            let text = format!(
                "{what} {}={orig} points at a ClOrdID already superseded by a replace; the live ClOrdID is {cur}",
                self.l(41)
            );
            self.add(Kind::StaleOrigClOrdID, Severity::Error, k, Some(o), text, Tags::default());
        }
        if let Some(p) = &self.r.orders[o].pending {
            let text = format!("{what} {}={cl} sent while {} from line {} is still pending", self.l(11), p.clordid, p.line);
            self.add(Kind::RequestWhilePending, Severity::Warning, k, Some(o), text, Tags::default());
        }
        let new_qty = num(m, 38);
        if kind == 'G' {
            if let Some(q) = new_qty {
                let cum = self.r.orders[o].cum;
                if q + QTY_EPS < cum {
                    let text = format!("replace to {}={} is below CumQty {}; it should be rejected", self.l(38), fmt_num(q), fmt_num(cum));
                    self.add(Kind::ReplaceBelowCum, Severity::Warning, k, Some(o), text, Tags::default());
                }
            }
        }
        if let Some(&other) = self.r.by_clordid.get(&cl) {
            let text = format!("{}={cl} was already used (order {})", self.l(11), self.r.orders[other].clordids[0]);
            self.add(Kind::DuplicateClOrdID, Severity::Error, k, Some(o), text, Tags::default());
        } else {
            self.r.by_clordid.insert(cl.clone(), o);
            self.r.orders[o].clordids.push(cl.clone());
        }
        let line = m.line;
        self.r.orders[o].pending = Some(Pending { kind, clordid: cl, orig, new_qty, msg: k, line });
    }

    /// Start tracking an order we only know from a report, at the state it reports.
    fn adopt(&mut self, k: usize, cl: &str) {
        let m = &self.msgs[k];
        let cum = num(m, 14).unwrap_or(0.0);
        let qty = num(m, 38).unwrap_or(cum + num(m, 151).unwrap_or(0.0));
        let state = match m.get(39).unwrap_or("") {
            "1" => State::Partial,
            "2" => State::Filled,
            "4" => State::Canceled,
            "8" => State::Rejected,
            "C" => State::Expired,
            "3" => State::DoneForDay,
            _ => State::New,
        };
        let mut ids = vec![cl.to_string()];
        if let Some(orig) = m.get(41) {
            if orig != cl {
                ids.insert(0, orig.to_string());
            }
        }
        let order = Order {
            clordids: ids.clone(),
            current: cl.to_string(),
            symbol: m.get(55).unwrap_or("").into(),
            side: m.get(54).unwrap_or("").into(),
            qty,
            qty_before_replace: None,
            cum,
            notional: cum * num(m, 6).unwrap_or(0.0),
            fill_prices: vec![],
            state,
            pending: None,
            dup_execs: 0,
            replaces: 0,
            overfilled: false,
            last_exec_msg: Some(k),
            created_msg: k,
            history: vec![k],
            broker_flow: Some(flow_of(m)),
            truncated_msg: None,
            damaged: false,
        };
        self.r.orders.push(order);
        let o = self.r.orders.len() - 1;
        for id in ids {
            self.r.by_clordid.entry(id).or_insert(o);
        }
        if let Some(e) = m.get(17) {
            self.exec_ids.insert(e.to_string(), (k, o));
        }
    }

    fn on_cancel_reject(&mut self, k: usize) {
        let m = &self.msgs[k];
        let flow = flow_of(m);
        self.r.exec_flows.insert(flow.clone());
        let Some(o) = self.lookup(m) else {
            let text = format!("OrderCancelReject for {}={} which was never sent", self.l(11), m.get(11).unwrap_or("?"));
            self.add(Kind::UnknownOrder, Severity::Error, k, None, text, Tags::default());
            return;
        };
        self.r.orders[o].history.push(k);
        self.r.orders[o].broker_flow = Some(flow);
        let cl = m.get(11).unwrap_or("");
        match &self.r.orders[o].pending {
            Some(p) if p.clordid == cl => self.r.orders[o].pending = None,
            Some(_) | None => {
                let text = format!("OrderCancelReject for {}={cl} with no matching pending request", self.l(11));
                self.add(Kind::UnsolicitedResponse, Severity::Warning, k, Some(o), text, Tags::default());
            }
        }
    }

    fn gap_since(&self, flow: &str, after: usize, upto: usize) -> Option<usize> {
        self.r.gaps.iter().position(|g| g.flow == flow && g.msg > after && g.msg <= upto)
    }

    fn on_exec(&mut self, k: usize, possdup: bool, recovered: bool) {
        let m = &self.msgs[k];
        let flow = flow_of(m);
        self.r.exec_flows.insert(flow.clone());
        let Some(o) = self.lookup(m) else {
            let cl = m.get(11).unwrap_or("?").to_string();
            let (sev, text) = if self.mid_session {
                (Severity::Info, format!("ExecutionReport for {}={cl}, an order sent before the log starts; tracking it from here", self.l(11)))
            } else {
                (Severity::Error, format!("ExecutionReport for {}={cl} which this session never sent; tracking it from here", self.l(11)))
            };
            let fi = self.add(Kind::UnknownOrder, sev, k, None, text, Tags::default());
            let hit = self.r.findings[fi].tags.log_damage;
            self.adopt(k, &cl);
            if hit {
                let o = self.r.orders.len() - 1;
                self.r.orders[o].damaged = true;
            }
            return;
        };
        self.r.orders[o].history.push(k);
        self.r.orders[o].broker_flow = Some(flow.clone());
        let et = m.get(150).unwrap_or("").to_string();
        let os = m.get(39).unwrap_or("").to_string();

        if let Some(eid) = m.get(17) {
            if let Some(&(prev, _)) = self.exec_ids.get(eid) {
                if possdup {
                    let text = format!("{}={eid} re-sent with PossDupFlag; ignored", self.l(17));
                    self.add(Kind::PossDupResend, Severity::Info, k, Some(o), text, Tags::default());
                } else {
                    self.r.orders[o].dup_execs += 1;
                    let pm = &self.msgs[prev];
                    let text = format!(
                        "{}={eid} already seen on line {} (seq {}) and {} is not set; applying it would count LastQty {} twice",
                        self.l(17),
                        pm.line,
                        pm.get(34).unwrap_or("?"),
                        self.l(43),
                        m.get(32).unwrap_or("0")
                    );
                    self.add(Kind::DuplicateExecID, Severity::Error, k, Some(o), text, Tags::default());
                }
                return;
            }
            self.exec_ids.insert(eid.to_string(), (k, o));
        }
        if recovered && num(m, 14).is_some_and(|c| c <= self.r.orders[o].cum + QTY_EPS) {
            let text = format!(
                "late resend of {}={} filled a sequence gap; the order had already been resynced past it, so it is not re-applied",
                self.l(17),
                m.get(17).unwrap_or("?")
            );
            self.add(Kind::PossDupResend, Severity::Info, k, Some(o), text, Tags::default());
            return;
        }

        // FIX 4.2 trade bust/correct, or 4.4 ExecType G/H: resync, don't judge.
        let trans = m.get(20).unwrap_or("0");
        let resync_only = matches!(trans, "1" | "2") || matches!(et.as_str(), "G" | "H" | "D" | "I" | "B");
        let rep_cum = num(m, 14);
        let rep_avg = num(m, 6);
        let rep_leaves = num(m, 151);

        let last_exec = self.r.orders[o].last_exec_msg.unwrap_or(self.r.orders[o].created_msg);
        if resync_only {
            let ord = &mut self.r.orders[o];
            if let (Some(c), Some(a)) = (rep_cum, rep_avg) {
                ord.cum = c;
                ord.notional = c * a;
            }
        } else {
            match et.as_str() {
                "0" => {
                    let st = self.r.orders[o].state;
                    if st != State::PendingNew && st != State::New {
                        let text = format!("{}=0 (NEW) received after the order was already {}", self.l(150), st.name());
                        self.add(Kind::IllegalTransition, Severity::Warning, k, Some(o), text, Tags::default());
                    }
                }
                "8" => {
                    let st = self.r.orders[o].state;
                    if st != State::PendingNew {
                        let text = format!("order rejected after it was already {}", st.name());
                        self.add(Kind::IllegalTransition, Severity::Error, k, Some(o), text, Tags::default());
                    }
                }
                "6" | "E" => {
                    let want = if et == "6" { 'F' } else { 'G' };
                    if !self.r.orders[o].pending.as_ref().is_some_and(|p| p.kind == want) {
                        let text = format!("{}={et} with no matching pending request", self.l(150));
                        self.add(Kind::UnsolicitedResponse, Severity::Warning, k, Some(o), text, Tags::default());
                    }
                }
                "4" => {
                    if self.r.orders[o].pending.as_ref().is_some_and(|p| p.kind == 'F') {
                        self.r.orders[o].pending = None;
                    }
                }
                "5" => {
                    let cl = m.get(11).unwrap_or("").to_string();
                    let matched = self.r.orders[o].pending.as_ref().is_some_and(|p| p.kind == 'G' && p.clordid == cl);
                    if !matched {
                        let text = format!("{}=5 (REPLACED) for {}={cl} with no matching pending OrderCancelReplaceRequest", self.l(150), self.l(11));
                        self.add(Kind::UnsolicitedResponse, Severity::Warning, k, Some(o), text, Tags::default());
                    }
                    let new_qty = num(m, 38).or_else(|| self.r.orders[o].pending.as_ref().and_then(|p| p.new_qty));
                    let ord = &mut self.r.orders[o];
                    if let Some(q) = new_qty {
                        ord.qty_before_replace = Some(ord.qty);
                        ord.qty = q;
                    }
                    ord.current = cl;
                    ord.replaces += 1;
                    ord.pending = None;
                }
                "F" | "1" | "2" => self.on_fill(k, o, &flow, last_exec, rep_cum, rep_avg),
                _ => {}
            }
        }

        // Non-fill reports must carry the CumQty our fills add up to.
        if !resync_only && !matches!(et.as_str(), "F" | "1" | "2") {
            if let Some(c) = rep_cum {
                let ours = self.r.orders[o].cum;
                if !approx(c, ours, QTY_EPS) {
                    let delta = c - ours;
                    let mut tags = Tags::default();
                    let mut text = format!(
                        "{}={} on {}={et} ({}) but the fills seen so far add up to {} (off by {}{})",
                        self.l(14),
                        fmt_num(c),
                        self.l(150),
                        self.dict.enum_desc(150, &et).unwrap_or("?"),
                        fmt_num(ours),
                        if delta > 0.0 { "+" } else { "" },
                        fmt_num(delta)
                    );
                    if let Some(g) = self.gap_since(&flow, last_exec, k) {
                        tags.gap = Some(g);
                        let gp = &self.r.gaps[g];
                        tags.log_damage = gp.log_damage;
                        text.push_str(&format!(
                            "; seq gap {}-{} on {} (line {}) fell between this and the order's previous report",
                            gp.from, gp.to, gp.flow, gp.line
                        ));
                    } else if self.r.orders[o].dup_execs > 0 {
                        tags.after_dup = true;
                    }
                    self.add(Kind::CumQtyMismatch, Severity::Error, k, Some(o), text, tags);
                    let ord = &mut self.r.orders[o];
                    ord.cum = c;
                    ord.notional = c * rep_avg.unwrap_or(0.0);
                }
            }
        }

        // Cross-field checks on every applied report.
        let qty = self.r.orders[o].qty;
        if let Some(q) = num(m, 38) {
            if !approx(q, qty, QTY_EPS) && et != "E" && et != "6" {
                let text = format!("{}={} but the order's current quantity is {}", self.l(38), fmt_num(q), fmt_num(qty));
                self.add(Kind::OrderQtyMismatch, Severity::Warning, k, Some(o), text, Tags::default());
            }
        }
        let cum = self.r.orders[o].cum;
        if let Some(lv) = rep_leaves {
            let terminal = matches!(os.as_str(), "2" | "3" | "4" | "8" | "C");
            let expect = if terminal { 0.0 } else { (qty - cum).max(0.0) };
            if !approx(lv, expect, QTY_EPS) {
                let mut tags = Tags::default();
                let why = if terminal {
                    format!("{} is {} so nothing should be left", self.l(39), self.dict.enum_desc(39, &os).unwrap_or(&os))
                } else {
                    format!("{} {} - {} {}", self.l(38), fmt_num(qty), self.l(14), fmt_num(cum))
                };
                let mut text = format!("{}={} but expected {} ({why})", self.l(151), fmt_num(lv), fmt_num(expect));
                if let Some(before) = self.r.orders[o].qty_before_replace {
                    if !terminal && approx(lv, (before - cum).max(0.0), QTY_EPS) {
                        tags.stale_qty = true;
                        text.push_str(&format!(
                            "; it equals the pre-replace quantity {} - {}, so LeavesQty was not recomputed after the replace",
                            fmt_num(before),
                            fmt_num(cum)
                        ));
                    }
                }
                self.add(Kind::LeavesQtyMismatch, Severity::Error, k, Some(o), text, tags);
            }
        }
        if cum > qty + QTY_EPS && !self.r.orders[o].overfilled {
            self.r.orders[o].overfilled = true;
            let mut tags = Tags::default();
            let mut text = format!("order overfilled: {} {} exceeds {} {}", self.l(14), fmt_num(cum), self.l(38), fmt_num(qty));
            if self.r.orders[o].dup_execs > 0 {
                tags.after_dup = true;
                text.push_str(&format!(" after {} duplicate ExecID(s) on this order", self.r.orders[o].dup_execs));
            }
            self.add(Kind::Overfill, Severity::Error, k, Some(o), text, tags);
        }
        if !resync_only && matches!(et.as_str(), "0" | "1" | "2" | "F") && !matches!(os.as_str(), "6" | "E" | "A") {
            let expect = if cum <= QTY_EPS {
                "0"
            } else if cum + QTY_EPS < qty {
                "1"
            } else {
                "2"
            };
            if os != expect {
                let text = format!(
                    "{}={os} ({}) but {} {} of {} implies {} ({})",
                    self.l(39),
                    self.dict.enum_desc(39, &os).unwrap_or("?"),
                    self.l(14),
                    fmt_num(cum),
                    fmt_num(qty),
                    expect,
                    self.dict.enum_desc(39, expect).unwrap_or("?")
                );
                self.add(Kind::OrdStatusMismatch, Severity::Error, k, Some(o), text, Tags::default());
            }
        }
        let ord = &mut self.r.orders[o];
        let new_state = match os.as_str() {
            "0" if !ord.state.terminal() => Some(State::New),
            "1" => Some(State::Partial),
            "2" => Some(State::Filled),
            "4" => Some(State::Canceled),
            "8" => Some(State::Rejected),
            "C" => Some(State::Expired),
            "3" => Some(State::DoneForDay),
            _ => None,
        };
        if let Some(s) = new_state {
            ord.state = s;
        }
        ord.last_exec_msg = Some(k);
    }

    fn on_fill(&mut self, k: usize, o: usize, flow: &str, last_exec: usize, rep_cum: Option<f64>, rep_avg: Option<f64>) {
        let m = &self.msgs[k];
        let st = self.r.orders[o].state;
        if st.terminal() {
            let text = format!("fill received after the order was already {}", st.name());
            self.add(Kind::IllegalTransition, Severity::Error, k, Some(o), text, Tags::default());
        }
        let lq = num(m, 32).unwrap_or(0.0);
        let lp = num(m, 31).unwrap_or(0.0);
        let prev = self.r.orders[o].cum;
        let expected = prev + lq;
        let rep = rep_cum.unwrap_or(expected);
        if !approx(rep, expected, QTY_EPS) {
            let delta = rep - expected;
            let mut tags = Tags::default();
            let mut text = format!(
                "{}={} but previous {} {} + {} {} = {} (off by {}{})",
                self.l(14),
                fmt_num(rep),
                self.l(14),
                fmt_num(prev),
                self.l(32),
                fmt_num(lq),
                fmt_num(expected),
                if delta > 0.0 { "+" } else { "" },
                fmt_num(delta)
            );
            if let Some(g) = self.gap_since(flow, last_exec, k) {
                tags.gap = Some(g);
                let gp = &self.r.gaps[g];
                tags.log_damage = gp.log_damage;
                text.push_str(&format!(
                    "; seq gap {}-{} on {} (line {}) fell between this and the order's previous report",
                    gp.from, gp.to, gp.flow, gp.line
                ));
            } else if self.r.orders[o].dup_execs > 0 {
                tags.after_dup = true;
            }
            self.add(Kind::CumQtyMismatch, Severity::Error, k, Some(o), text, tags);
            // Resync to the counterparty's view so one miss doesn't cascade.
            let ord = &mut self.r.orders[o];
            ord.cum = rep;
            ord.notional = rep * rep_avg.unwrap_or(lp);
            ord.fill_prices.push(lp);
            return;
        }
        let ord = &mut self.r.orders[o];
        ord.cum = expected;
        ord.notional += lq * lp;
        ord.fill_prices.push(lp);
        let want = if ord.cum > 0.0 { ord.notional / ord.cum } else { 0.0 };
        let n_fills = ord.fill_prices.len();
        let mean = ord.fill_prices.iter().sum::<f64>() / n_fills as f64;
        if let Some(a) = rep_avg {
            if !approx(a, want, PX_EPS.max(want.abs() * 1e-9)) {
                let mut tags = Tags::default();
                let mut text = format!(
                    "{}={} but the quantity-weighted average of {} fill(s) is {}",
                    self.l(6),
                    fmt_num(a),
                    n_fills,
                    fmt_num((want * 1e6).round() / 1e6)
                );
                if approx(a, mean, PX_EPS) && !approx(mean, want, PX_EPS) {
                    tags.simple_mean = true;
                    text.push_str(&format!("; it equals the plain mean of {} values, i.e. fills are not weighted by {}", self.l(31), self.l(32)));
                }
                self.add(Kind::AvgPxMismatch, Severity::Error, k, Some(o), text, tags);
            }
        }
    }
}

pub fn flow_of(m: &RawMessage) -> String {
    format!("{}->{}", m.get(49).unwrap_or("?"), m.get(56).unwrap_or("?"))
}

fn num(m: &RawMessage, tag: u32) -> Option<f64> {
    m.get(tag).and_then(|v| v.parse::<f64>().ok())
}

pub fn replay(dict: &Dictionary, msgs: &[RawMessage], vals: &[Validated]) -> Replay {
    let mut c = Ctx { dict, msgs, r: Replay::default(), expected: HashMap::new(), exec_ids: HashMap::new(), truncated_noseq: None, unattributed: Vec::new(), mid_session: msgs.first().is_some_and(|m| m.get(35) != Some("A")) };
    for k in 0..msgs.len() {
        let m = &msgs[k];
        let mt = m.get(35).unwrap_or("?").to_string();
        c.r.stats.messages += 1;
        *c.r.stats.by_type.entry(mt.clone()).or_default() += 1;
        if !m.truncated {
            c.r.stats.flows.insert(flow_of(m));
        }
        let v = &vals[k];
        if v.has_errors() {
            c.r.stats.malformed += 1;
            let first = v.issues.iter().find(|i| i.severity == Severity::Error).unwrap();
            let wire = v.issues.iter().any(|i| matches!(i.code, "BodyLength" | "CheckSum" | "Framing" | "Malformed"));
            let multibyte = v.issues.iter().any(|i| i.code == "BodyLength" && i.text.contains("counting characters"));
            let n = v.count(Severity::Error);
            let text = format!(
                "{} failed validation ({n} error{}): {}",
                dict.msg_name(&mt),
                if n == 1 { "" } else { "s" },
                first.text
            );
            let order = c.lookup(m);
            let text = if m.truncated {
                format!("{} is cut off in the log (no CheckSum); its content was not applied", dict.msg_name(&mt))
            } else {
                text
            };
            c.add(Kind::Malformed, Severity::Error, k, order, text, Tags { wire, multibyte, truncated: m.truncated, ..Tags::default() });
            if m.truncated {
                match order {
                    Some(o) => {
                        c.r.orders[o].truncated_msg = Some(k);
                        c.r.orders[o].history.push(k);
                    }
                    None => c.unattributed.push(k),
                }
            }
        }
        let possdup = m.get(43) == Some("Y") || m.get(97) == Some("Y");
        let outcome = c.sequence(k);
        if outcome == SeqOutcome::Skip {
            continue;
        }
        let recovered = outcome == SeqOutcome::Recovered;
        if m.truncated {
            continue;
        }
        match mt.as_str() {
            "D" => c.on_new(k),
            "F" => c.on_request(k, 'F'),
            "G" => c.on_request(k, 'G'),
            "8" => c.on_exec(k, possdup, recovered),
            "9" => c.on_cancel_reject(k),
            _ => {}
        }
    }

    // End of log: unanswered requests, unrecovered gaps.
    for o in 0..c.r.orders.len() {
        let ord = c.r.orders[o].clone();
        if let Some(p) = &ord.pending {
            let what = if p.kind == 'G' { "OrderCancelReplaceRequest" } else { "OrderCancelRequest" };
            let mut tags = Tags::default();
            let flow = ord.broker_flow.clone();
            if let Some(g) = c.r.gaps.iter().position(|g| Some(&g.flow) == flow.as_ref() && g.msg > p.msg && !g.missing.is_empty()) {
                tags.gap = Some(g);
            }
            let text = format!("{what} {}={} was never answered (no ExecutionReport or OrderCancelReject)", dict.label(11), p.clordid);
            c.add(Kind::Unanswered, Severity::Warning, p.msg, Some(o), text, tags);
        }
        if ord.state == State::PendingNew {
            let mut tags = Tags::default();
            if let Some(g) = c.r.gaps.iter().position(|g| g.msg > ord.created_msg && !g.missing.is_empty() && c.r.exec_flows.contains(&g.flow)) {
                tags.gap = Some(g);
            }
            let text = format!("NewOrderSingle {}={} was never acknowledged", dict.label(11), ord.clordids[0]);
            c.add(Kind::NoAck, Severity::Warning, ord.created_msg, Some(o), text, tags);
        }
    }
    for g in &c.r.gaps {
        let f = &mut c.r.findings[g.finding];
        if g.missing.is_empty() {
            f.severity = Severity::Info;
            f.text.push_str("; recovered by resend/gap-fill");
        } else if g.missing.len() < (g.to - g.from + 1) as usize {
            f.text.push_str(&format!("; {} still missing after resend", g.missing.len()));
        } else {
            f.text.push_str("; never resent");
        }
    }

    for f in c.r.findings.iter_mut() {
        if f.kind == Kind::SeqGap {
            continue;
        }
        if let Some(g) = f.tags.gap {
            if c.r.gaps[g].missing.is_empty() && f.severity != Severity::Info {
                f.severity = Severity::Info;
                f.text.push_str(" (the gap was later recovered by resend, so this is ordering, not loss)");
            }
        }
    }
    let s = &mut c.r.stats;
    s.orders = c.r.orders.len();
    for o in &c.r.orders {
        match o.state {
            State::Filled => s.filled += 1,
            State::Canceled => s.canceled += 1,
            State::Rejected => s.rejected += 1,
            _ if !o.state.terminal() => s.open += 1,
            _ => {}
        }
        if o.replaces > 0 {
            s.replaced += 1;
        }
    }
    c.r.findings.sort_by_key(|f| (f.msg, f.kind));
    c.r
}
