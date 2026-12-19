//! Root-cause ranking. Every finding votes for the cause that best explains it,
//! weighted by severity and by whether it carries a matching signature (a CumQty
//! jump next to a sequence gap, an AvgPx equal to the unweighted mean, ...).
//! Causes are then ranked by score, so the first line of the report is the
//! thing a human should look at first.

use crate::dict::{Dictionary, Severity};
use crate::lifecycle::{fmt_num, Finding, Kind, Replay};
use crate::msg::RawMessage;
use crate::render::Style;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Cause {
    MissedInbound,
    UnflaggedResend,
    AvgPxCalc,
    LeavesNotRecomputed,
    ClientChain,
    Encoding,
    MessageConstruction,
    CounterpartyState,
    OutboundGap,
    Unanswered,
    LogDamage,
}

impl Cause {
    pub fn title(self) -> &'static str {
        match self {
            Cause::MissedInbound => "Execution reports lost in an inbound sequence gap",
            Cause::UnflaggedResend => "Counterparty re-sent messages without PossDupFlag",
            Cause::AvgPxCalc => "Counterparty AvgPx calculation is wrong",
            Cause::LeavesNotRecomputed => "LeavesQty not recomputed after cancel/replace",
            Cause::ClientChain => "Our cancel/replace chain handling (OrigClOrdID / ClOrdID)",
            Cause::Encoding => "Wire encoding: BodyLength / CheckSum corruption",
            Cause::MessageConstruction => "Messages built against the wrong spec",
            Cause::CounterpartyState => "Counterparty order state machine inconsistencies",
            Cause::OutboundGap => "Outbound sequence gap (our messages missing)",
            Cause::Unanswered => "Requests the counterparty never answered",
            Cause::LogDamage => "The log file itself is damaged (cut-off lines)",
        }
    }
    pub fn next_step(self) -> &'static str {
        match self {
            Cause::MissedInbound => "Check whether a ResendRequest was sent for the gap and why the resend never arrived; then reconcile the affected orders against the counterparty's drop copy.",
            Cause::UnflaggedResend => "Ask the counterparty about their recovery/replay path: replayed ExecutionReports must carry PossDupFlag(43)=Y and the original MsgSeqNum. Make sure our side dedupes on ExecID.",
            Cause::AvgPxCalc => "Send the counterparty one affected order with its fills: AvgPx should be sum(LastQty*LastPx)/CumQty.",
            Cause::LeavesNotRecomputed => "Raise with the counterparty: after ExecType=5 (Replaced) LeavesQty must be new OrderQty - CumQty.",
            Cause::ClientChain => "Fix our OMS: OrigClOrdID must always be the most recent acknowledged ClOrdID of the chain, and ClOrdIDs must be unique.",
            Cause::Encoding => "Look at the sender's encoder: BodyLength must count bytes (UTF-8), not characters, and CheckSum is computed over the exact bytes sent.",
            Cause::MessageConstruction => "Diff the sender's message templates against the dictionary: missing required or conditionally required fields, bad enums or broken groups.",
            Cause::CounterpartyState => "Walk one affected order with `fixdiag trace` and compare each OrdStatus/LeavesQty with the fills.",
            Cause::OutboundGap => "Check our sender's persistence/store: we skipped sequence numbers on our own outbound stream.",
            Cause::Unanswered => "Ask the counterparty for the status of these ClOrdIDs (OrderStatusRequest) and check their logs for rejects.",
            Cause::LogDamage => "Get a clean copy of the log (or the engine's message store) before blaming either side: these findings come from lines that were cut off when the log was written or copied.",
        }
    }
}

pub fn cause_of(f: &Finding, r: &Replay) -> Option<Cause> {
    let inbound_gap = |g: usize| r.exec_flows.contains(&r.gaps[g].flow);
    if f.tags.truncated || f.tags.log_damage {
        return Some(Cause::LogDamage);
    }
    Some(match f.kind {
        Kind::Malformed => {
            if f.tags.wire {
                Cause::Encoding
            } else {
                Cause::MessageConstruction
            }
        }
        Kind::SeqGap => {
            if f.severity == Severity::Info {
                return None;
            }
            if r.exec_flows.contains(&f.flow) {
                Cause::MissedInbound
            } else {
                Cause::OutboundGap
            }
        }
        Kind::PossDupResend => return None,
        _ if f.severity == Severity::Info => return None,
        Kind::SeqTooLow | Kind::DuplicateExecID => Cause::UnflaggedResend,
        Kind::CumQtyMismatch => match f.tags.gap {
            Some(g) if inbound_gap(g) => Cause::MissedInbound,
            _ if f.tags.after_dup => Cause::UnflaggedResend,
            _ => Cause::CounterpartyState,
        },
        Kind::Overfill => {
            if f.tags.after_dup {
                Cause::UnflaggedResend
            } else {
                Cause::CounterpartyState
            }
        }
        Kind::AvgPxMismatch => Cause::AvgPxCalc,
        Kind::LeavesQtyMismatch => {
            if f.tags.stale_qty {
                Cause::LeavesNotRecomputed
            } else {
                Cause::CounterpartyState
            }
        }
        Kind::DuplicateClOrdID | Kind::UnknownOrigClOrdID | Kind::StaleOrigClOrdID | Kind::RequestWhilePending | Kind::ReplaceBelowCum => {
            Cause::ClientChain
        }
        Kind::UnknownOrder => {
            if r.gaps.iter().any(|g| !r.exec_flows.contains(&g.flow)) {
                Cause::OutboundGap
            } else {
                Cause::ClientChain
            }
        }
        Kind::OrdStatusMismatch | Kind::IllegalTransition | Kind::UnsolicitedResponse | Kind::OrderQtyMismatch => Cause::CounterpartyState,
        Kind::Unanswered | Kind::NoAck => match f.tags.gap {
            Some(g) if inbound_gap(g) => Cause::MissedInbound,
            _ => Cause::Unanswered,
        },
    })
}

fn weight(f: &Finding) -> f64 {
    let base = match f.severity {
        Severity::Error => 3.0,
        Severity::Warning => 1.0,
        Severity::Info => 0.2,
    };
    // Findings that carry a specific signature are stronger evidence.
    let sig = f.tags.log_damage || f.tags.gap.is_some() && f.kind != Kind::SeqGap || f.tags.simple_mean || f.tags.stale_qty || f.tags.after_dup || f.tags.multibyte;
    if sig {
        base * 2.0
    } else {
        base
    }
}

#[derive(Debug, Clone)]
pub struct Ranked {
    pub cause: Cause,
    pub score: f64,
    pub confidence: f64,
    pub findings: Vec<usize>,
    pub orders: BTreeSet<usize>,
    pub signatures: usize,
}

pub fn rank(r: &Replay) -> Vec<Ranked> {
    let mut by: BTreeMap<Cause, Ranked> = BTreeMap::new();
    for (i, f) in r.findings.iter().enumerate() {
        let Some(c) = cause_of(f, r) else { continue };
        let e = by.entry(c).or_insert(Ranked { cause: c, score: 0.0, confidence: 0.0, findings: vec![], orders: BTreeSet::new(), signatures: 0 });
        e.score += weight(f);
        e.findings.push(i);
        if let Some(o) = f.order {
            e.orders.insert(o);
        }
        if weight(f) > 3.0 || (f.severity == Severity::Warning && weight(f) > 1.0) {
            e.signatures += 1;
        }
    }
    // Breadth: a cause touching many distinct orders matters more.
    for e in by.values_mut() {
        e.score += 1.5 * e.orders.len() as f64;
    }
    // Damage to the log file is not a session problem: it doesn't compete with
    // real causes. It is listed after them and only leads when it's all there is.
    let only_log = by.keys().all(|c| *c == Cause::LogDamage);
    let total: f64 = by.values().filter(|e| only_log || e.cause != Cause::LogDamage).map(|e| e.score).sum();
    let mut out: Vec<Ranked> = by.into_values().collect();
    for e in &mut out {
        e.confidence = if e.cause == Cause::LogDamage && !only_log {
            0.0
        } else if total > 0.0 {
            e.score / total
        } else {
            0.0
        };
    }
    out.sort_by(|a, b| {
        (a.cause == Cause::LogDamage)
            .cmp(&(b.cause == Cause::LogDamage))
            .then(b.score.partial_cmp(&a.score).unwrap())
            .then(a.cause.cmp(&b.cause))
    });
    out
}

fn bar(p: f64) -> String {
    let n = (p * 20.0).round() as usize;
    format!("{}{}", "#".repeat(n), ".".repeat(20 - n.min(20)))
}

fn finding_line(f: &Finding, r: &Replay, st: Style) -> String {
    let who = f.order.map(|o| format!(" [{}]", r.orders[o].clordids[0])).unwrap_or_default();
    let seq = f.seq.map(|s| format!(" seq {s}")).unwrap_or_default();
    format!("{} line {}{seq} {}{who}: {}", st.sev(f.severity), f.line, st.dim(&f.flow), f.text)
}

pub struct ReportOpts {
    pub top: usize,
    pub examples: usize,
    pub style: Style,
}

pub fn report(dict: &Dictionary, msgs: &[RawMessage], r: &Replay, opts: &ReportOpts) -> String {
    let st = opts.style;
    let s = &r.stats;
    let mut out = String::new();
    out.push_str(&st.bold(&format!("FIX session diagnosis ({})\n", dict.begin_string)));
    let types: Vec<String> = s.by_type.iter().map(|(t, n)| format!("{}={n}", dict.msg_name(t))).collect();
    out.push_str(&format!("  messages   {} ({})\n", s.messages, types.join(", ")));
    out.push_str(&format!("  flows      {}\n", s.flows.iter().cloned().collect::<Vec<_>>().join(", ")));
    out.push_str(&format!(
        "  orders     {} (filled {}, canceled {}, rejected {}, still open {}, replaced at least once {})\n",
        s.orders, s.filled, s.canceled, s.rejected, s.open, s.replaced
    ));
    out.push_str(&format!("  input      {}\n", r.hygiene.summary()));
    for (ln, txt) in r.hygiene.noise_samples.iter().take(3) {
        out.push_str(&format!("             {}\n", st.dim(&format!("skipped line {ln}: {txt}"))));
    }
    out.push_str(&format!("  malformed  {}\n", s.malformed));
    let gaps_open = r.gaps.iter().filter(|g| !g.missing.is_empty()).count();
    out.push_str(&format!("  seq gaps   {} ({} unrecovered)\n\n", r.gaps.len(), gaps_open));

    let ranked = rank(r);
    if ranked.is_empty() {
        out.push_str(&st.green("No anomalies found: every order's CumQty, LeavesQty and AvgPx reconcile and sequence numbers are contiguous.\n"));
        return out;
    }
    out.push_str(&st.bold("Likely root causes, most likely first\n"));
    let shown: Vec<&Ranked> = {
        let mut v: Vec<&Ranked> = ranked.iter().filter(|c| c.cause != Cause::LogDamage).take(opts.top).collect();
        v.extend(ranked.iter().filter(|c| c.cause == Cause::LogDamage));
        v
    };
    for (i, c) in shown.into_iter().enumerate() {
        let first = c.findings.iter().map(|&j| r.findings[j].line).min().unwrap_or(0);
        let side = c.cause == Cause::LogDamage && ranked.len() > 1;
        out.push_str(&format!(
            "\n{} {}  {}\n",
            st.bold(&if side { "Also:".to_string() } else { format!("#{}", i + 1) }),
            st.bold(c.cause.title()),
            st.dim(&if side { "[not a session problem; check these lines before trusting the findings around them]".to_string() } else { format!("[{} {:>3.0}%]", bar(c.confidence), c.confidence * 100.0) })
        ));
        out.push_str(&format!(
            "   {} finding(s) across {} order(s), {} with a matching signature; first seen line {first}\n",
            c.findings.len(),
            c.orders.len(),
            c.signatures
        ));
        out.push_str(&format!("   {}\n", summary(c, r, msgs)));
        // Show signature findings first, then the rest, in log order.
        let mut ex: Vec<usize> = c.findings.clone();
        ex.sort_by_key(|&j| (weight(&r.findings[j]) <= 3.0, r.findings[j].msg));
        for &j in ex.iter().take(opts.examples) {
            out.push_str(&format!("     - {}\n", finding_line(&r.findings[j], r, st)));
        }
        if c.findings.len() > opts.examples {
            out.push_str(&format!("     ... and {} more\n", c.findings.len() - opts.examples));
        }
        out.push_str(&format!("   {} {}\n", st.cyan("next:"), c.cause.next_step()));
    }

    out.push_str(&format!("\n{}\n", st.bold("All findings by type")));
    let mut counts: BTreeMap<Kind, (usize, Severity)> = BTreeMap::new();
    for f in &r.findings {
        let e = counts.entry(f.kind).or_insert((0, f.severity));
        e.0 += 1;
        if (f.severity as u8) < (e.1 as u8) {
            e.1 = f.severity;
        }
    }
    for (k, (n, sev)) in counts {
        out.push_str(&format!("  {} {:>6}  {}\n", st.sev(sev), n, k.name()));
    }
    out
}

pub fn summary(c: &Ranked, r: &Replay, msgs: &[RawMessage]) -> String {
    let fs: Vec<&Finding> = c.findings.iter().map(|&j| &r.findings[j]).collect();
    let count = |k: Kind| fs.iter().filter(|f| f.kind == k).count();
    match c.cause {
        Cause::MissedInbound => {
            let gaps: BTreeSet<usize> = fs.iter().filter_map(|f| f.tags.gap).collect();
            let missing: usize = gaps.iter().map(|&g| r.gaps[g].missing.len()).sum();
            let jumps = count(Kind::CumQtyMismatch);
            let unans = count(Kind::Unanswered) + count(Kind::NoAck);
            format!(
                "{} unrecovered gap(s) ({missing} message(s) never received). {jumps} CumQty jump(s) and {unans} unanswered request(s) line up with them, which is what dropped fills/acks look like.",
                gaps.len().max(count(Kind::SeqGap))
            )
        }
        Cause::UnflaggedResend => format!(
            "{} duplicate ExecID(s) and {} low MsgSeqNum(s) arrived without PossDupFlag; {} order(s) ended up overfilled or with CumQty off because of them.",
            count(Kind::DuplicateExecID),
            count(Kind::SeqTooLow),
            count(Kind::Overfill) + count(Kind::CumQtyMismatch)
        ),
        Cause::AvgPxCalc => {
            let sm = fs.iter().filter(|f| f.tags.simple_mean).count();
            format!(
                "{} AvgPx mismatch(es) while CumQty reconciles; {sm} of them equal the plain mean of LastPx, so the counterparty is averaging prices without weighting by LastQty.",
                fs.len()
            )
        }
        Cause::LeavesNotRecomputed => format!(
            "{} LeavesQty value(s) equal the pre-replace OrderQty minus CumQty on {} replaced order(s).",
            fs.iter().filter(|f| f.tags.stale_qty).count(),
            c.orders.len()
        ),
        Cause::ClientChain => format!(
            "{} stale OrigClOrdID, {} unknown OrigClOrdID, {} duplicate ClOrdID, {} request(s) sent while another was pending. These come from our side of the session.",
            count(Kind::StaleOrigClOrdID),
            count(Kind::UnknownOrigClOrdID),
            count(Kind::DuplicateClOrdID),
            count(Kind::RequestWhilePending)
        ),
        Cause::Encoding => {
            let mb = fs.iter().filter(|f| f.tags.multibyte).count();
            let senders: BTreeSet<&str> = fs.iter().map(|f| f.flow.as_str()).collect();
            let mut s = format!("{} message(s) fail BodyLength/CheckSum, all from {}.", fs.len(), senders.into_iter().collect::<Vec<_>>().join(", "));
            if mb > 0 {
                s.push_str(&format!(" {mb} of them contain non-ASCII text and are short by exactly the extra UTF-8 bytes."));
            }
            s
        }
        Cause::MessageConstruction => {
            let mut types: BTreeMap<String, usize> = BTreeMap::new();
            for f in &fs {
                *types.entry(msgs[f.msg].get(35).unwrap_or("?").to_string()).or_default() += 1;
            }
            let t: Vec<String> = types.iter().map(|(k, v)| format!("MsgType {k}: {v}")).collect();
            format!("{} message(s) violate the dictionary ({}). Run `fixdiag validate` on the log to see each one annotated.", fs.len(), t.join(", "))
        }
        Cause::CounterpartyState => format!(
            "{} OrdStatus, {} LeavesQty, {} CumQty, {} transition and {} unsolicited-response problems with no better explanation.",
            count(Kind::OrdStatusMismatch),
            count(Kind::LeavesQtyMismatch),
            count(Kind::CumQtyMismatch) + count(Kind::Overfill),
            count(Kind::IllegalTransition),
            count(Kind::UnsolicitedResponse)
        ),
        Cause::OutboundGap => format!("{} gap(s) on a flow that only carries our orders.", count(Kind::SeqGap)),
        Cause::LogDamage => format!(
            "{} message(s) are cut off in the log, and {} downstream finding(s) on the same orders are explained by the data lost in those lines.",
            fs.iter().filter(|f| f.tags.truncated).count(),
            fs.iter().filter(|f| f.tags.log_damage).count()
        ),
        Cause::Unanswered => format!(
            "{} request(s) and {} new order(s) got no response by the end of the log, with no sequence gap to explain it.",
            count(Kind::Unanswered),
            count(Kind::NoAck)
        ),
    }
}

/// Timeline of one order chain, with findings inline.
pub fn trace(dict: &Dictionary, msgs: &[RawMessage], r: &Replay, clordid: &str, st: Style) -> Option<String> {
    let &o = r.by_clordid.get(clordid)?;
    let ord = &r.orders[o];
    let mut out = String::new();
    out.push_str(&st.bold(&format!(
        "Order {}  {} {} {}  chain: {}\n",
        ord.clordids[0],
        dict.enum_desc(54, &ord.side).unwrap_or(&ord.side),
        fmt_num(ord.qty),
        ord.symbol,
        ord.clordids.join(" -> ")
    )));
    out.push_str(&format!("  final state {}, CumQty {}, AvgPx {}\n\n", ord.state.name(), fmt_num(ord.cum), if ord.cum > 0.0 { fmt_num((ord.notional / ord.cum * 1e6).round() / 1e6) } else { "-".into() }));
    let keys = [11u32, 41, 150, 39, 38, 32, 31, 14, 151, 6, 17, 102];
    let mut hist = ord.history.clone();
    for f in &r.findings {
        if f.order == Some(o) && !hist.contains(&f.msg) {
            hist.push(f.msg);
        }
    }
    hist.sort();
    hist.dedup();
    for k in hist {
        let m = &msgs[k];
        let mt = m.get(35).unwrap_or("?");
        let fields: Vec<String> = keys
            .iter()
            .filter_map(|t| {
                m.get(*t).map(|v| match dict.enum_desc(*t, v) {
                    Some(d) if matches!(t, 150 | 39) => format!("{}={v}({d})", dict.name(*t)),
                    _ => format!("{}={v}", dict.name(*t)),
                })
            })
            .collect();
        out.push_str(&format!(
            "  line {:>6} seq {:>6} {:<22} {:<26} {}\n",
            m.line,
            m.get(34).unwrap_or("?"),
            st.dim(&crate::lifecycle::flow_of(m)),
            st.bold(&dict.msg_name(mt)),
            fields.join(" ")
        ));
        for f in r.findings.iter().filter(|f| f.msg == k && (f.order == Some(o) || f.order.is_none())) {
            out.push_str(&format!("{:>18}{} {}\n", "", st.sev(f.severity), f.text));
        }
    }
    Some(out)
}
