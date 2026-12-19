//! Synthetic session generator. Simulates a buy side (us) and a broker trading
//! thousands of interleaved orders, with optional fault injection so the
//! diagnostics have something real to find. All data is made up.

use crate::msg::encode;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Broker fills dropped on the wire: inbound sequence gaps.
    Gap,
    /// Broker re-sends fills with a new MsgSeqNum and no PossDupFlag.
    DupFill,
    /// Broker reports AvgPx as the unweighted mean of LastPx.
    AvgPx,
    /// Broker keeps computing LeavesQty from the pre-replace quantity.
    LeavesReplace,
    /// We send a cancel whose OrigClOrdID is the original, not the latest, ClOrdID.
    StaleOrig,
    /// Broker counts BodyLength in characters on messages with accented text.
    Utf8Len,
    /// We send limit orders without Price (broker rejects them).
    MissingPrice,
}

impl Fault {
    pub const ALL: [Fault; 7] = [Fault::Gap, Fault::DupFill, Fault::AvgPx, Fault::LeavesReplace, Fault::StaleOrig, Fault::Utf8Len, Fault::MissingPrice];
    pub fn name(self) -> &'static str {
        match self {
            Fault::Gap => "gap",
            Fault::DupFill => "dupfill",
            Fault::AvgPx => "avgpx",
            Fault::LeavesReplace => "leaves",
            Fault::StaleOrig => "stale",
            Fault::Utf8Len => "utf8",
            Fault::MissingPrice => "noprice",
        }
    }
    pub fn default_rate(self) -> f64 {
        match self {
            Fault::Gap => 0.004,
            Fault::DupFill => 0.004,
            Fault::AvgPx => 0.03,
            Fault::LeavesReplace => 0.5,
            Fault::StaleOrig => 0.02,
            Fault::Utf8Len => 0.003,
            Fault::MissingPrice => 0.01,
        }
    }
    pub fn parse(s: &str) -> Result<(Fault, f64), String> {
        let (name, rate) = match s.split_once('=') {
            Some((n, r)) => (n, Some(r.parse::<f64>().map_err(|_| format!("bad rate in '{s}'"))?)),
            None => (s, None),
        };
        let f = Fault::ALL
            .into_iter()
            .find(|f| f.name() == name)
            .ok_or_else(|| format!("unknown fault '{name}' (known: {})", Fault::ALL.map(|f| f.name()).join(", ")))?;
        Ok((f, rate.unwrap_or(f.default_rate())))
    }
}

#[derive(Debug, Clone)]
pub struct GenConfig {
    pub orders: usize,
    pub seed: u64,
    pub begin_string: String,
    pub faults: Vec<(Fault, f64)>,
    pub delim: u8,
    /// Wrap the log in realistic dirt (see `dirty`).
    pub dirty: bool,
}

impl Default for GenConfig {
    fn default() -> Self {
        GenConfig { orders: 2000, seed: 42, begin_string: "FIX.4.4".into(), faults: vec![], delim: b'|', dirty: false }
    }
}

pub struct GenOutput {
    pub log: String,
    /// Ground truth: what was injected, for checking the diagnosis.
    pub truth: Vec<String>,
    pub messages: usize,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn f(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
    fn chance(&mut self, p: f64) -> bool {
        self.f() < p
    }
}

#[derive(Clone, Copy, PartialEq)]
enum EvFault {
    None,
    Drop,
    Dup,
    Utf8,
}

struct Ev {
    t: u64,
    order: usize,
    sub: u32,
    from_client: bool,
    body: Vec<(u32, String)>,
    fault: EvFault,
}

const SYMBOLS: [(&str, f64); 12] = [
    ("ACME", 41.20),
    ("GLOBX", 118.75),
    ("NORTHW", 23.05),
    ("QUANTA", 312.40),
    ("RIVET", 8.62),
    ("SOLARA", 57.90),
    ("TIDAL", 76.33),
    ("UMBRA", 194.10),
    ("VERDE", 15.47),
    ("WAVELN", 263.80),
    ("XENO", 33.33),
    ("ZEPHR", 101.01),
];

fn px(x: f64) -> String {
    format!("{x:.2}")
}
fn avg(x: f64) -> String {
    let s = format!("{x:.6}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}
fn ts(ms: u64) -> String {
    let base = 9 * 3_600_000 + 30 * 60_000;
    let t = base + ms;
    format!("20261218-{:02}:{:02}:{:02}.{:03}", t / 3_600_000, (t / 60_000) % 60, (t / 1000) % 60, t % 1000)
}

struct Broker {
    cum: u64,
    notional: f64,
    lps: Vec<f64>,
    qty: u64,
    orig_qty: u64,
    replaced: bool,
    avgpx_bug: bool,
    leaves_bug: bool,
}

impl Broker {
    fn avg(&self) -> f64 {
        if self.cum == 0 {
            0.0
        } else if self.avgpx_bug {
            self.lps.iter().sum::<f64>() / self.lps.len() as f64
        } else {
            self.notional / self.cum as f64
        }
    }
    fn leaves(&self, terminal: bool) -> u64 {
        if terminal {
            0
        } else if self.leaves_bug && self.replaced {
            self.orig_qty.saturating_sub(self.cum)
        } else {
            self.qty.saturating_sub(self.cum)
        }
    }
}

pub fn generate(cfg: &GenConfig) -> GenOutput {
    let mut rng = Rng(cfg.seed);
    let v42 = cfg.begin_string == "FIX.4.2";
    let rate = |f: Fault| cfg.faults.iter().find(|(x, _)| *x == f).map(|(_, r)| *r).unwrap_or(0.0);
    let mut truth: Vec<String> = Vec::new();
    let mut evs: Vec<Ev> = Vec::new();
    let mut exec_seq = 0u64;
    let mut next_exec = || {
        exec_seq += 1;
        format!("EX{exec_seq:08}")
    };

    for i in 0..cfg.orders {
        let mut t = i as u64 * 150 + rng.range(0, 140);
        let mut sub = 0u32;
        let mut push = |evs: &mut Vec<Ev>, t: u64, client: bool, body: Vec<(u32, String)>| {
            sub += 1;
            evs.push(Ev { t, order: i, sub, from_client: client, body, fault: EvFault::None });
            evs.len() - 1
        };
        let (sym, mid) = SYMBOLS[rng.range(0, SYMBOLS.len() as u64 - 1) as usize];
        let mid = mid * (1.0 + (rng.f() - 0.5) * 0.02);
        let side = if rng.chance(0.55) { "1" } else { "2" };
        let qty = 100 * rng.range(2, 60);
        let limit = rng.chance(0.75);
        let lim_px = if side == "1" { mid * 1.002 } else { mid * 0.998 };
        let root = format!("ORD{:06}", i + 1);
        let order_id = format!("BRK{:06}", i + 1);
        let no_price = limit && rng.chance(rate(Fault::MissingPrice));
        let stale = rng.chance(rate(Fault::StaleOrig));
        let mut b = Broker { cum: 0, notional: 0.0, lps: vec![], qty, orig_qty: qty, replaced: false, avgpx_bug: rng.chance(rate(Fault::AvgPx)), leaves_bug: false };

        // NewOrderSingle
        let mut d: Vec<(u32, String)> = vec![(35, "D".into()), (11, root.clone())];
        if !v42 && rng.chance(0.3) {
            let n = rng.range(1, 2);
            d.push((453, n.to_string()));
            d.push((448, format!("TRDR{:02}", rng.range(1, 40))));
            d.push((447, "D".into()));
            d.push((452, "11".into()));
            if rng.chance(0.5) {
                d.push((802, "1".into()));
                d.push((523, format!("DESK{}", rng.range(1, 9))));
                d.push((803, "4".into()));
            }
            if n == 2 {
                d.push((448, "FIRMX".into()));
                d.push((447, "D".into()));
                d.push((452, "1".into()));
            }
        }
        d.push((1, format!("ACCT{:03}", rng.range(1, 120))));
        if rng.chance(0.1) {
            let a = (qty / 200) * 100;
            d.extend([(78, "2".into()), (79, "FUND-A".into()), (80, a.to_string()), (79, "FUND-B".into()), (80, (qty - a).to_string())]);
        }
        d.push((21, "1".into()));
        d.extend([(55, sym.into()), (54, side.into()), (60, ts(t)), (38, qty.to_string())]);
        d.push((40, if limit { "2" } else { "1" }.into()));
        if limit && !no_price {
            d.push((44, px(lim_px)));
        }
        d.push((59, "0".into()));
        push(&mut evs, t, true, d);

        let exec_hdr = |b: &Broker, cl: &str, orig: Option<&str>, eid: String, et: &str, os: &str| {
            let mut f: Vec<(u32, String)> = vec![(35, "8".into()), (37, order_id.clone()), (11, cl.to_string())];
            if let Some(o) = orig {
                f.push((41, o.to_string()));
            }
            f.push((17, eid));
            if v42 {
                f.push((20, "0".into()));
            }
            f.extend([(150, et.into()), (39, os.into()), (55, sym.into()), (54, side.into()), (38, b.qty.to_string())]);
            f
        };

        t += rng.range(1, 15);
        let reject = no_price || rng.chance(0.02);
        if reject {
            let mut f = exec_hdr(&b, &root, None, next_exec(), "8", "8");
            f.push((103, if no_price { "99" } else { "3" }.into()));
            f.extend([(151, "0".into()), (14, "0".into()), (6, "0".into()), (60, ts(t))]);
            f.push((58, if no_price { "Price required for limit order" } else { "Order exceeds limit" }.into()));
            push(&mut evs, t, false, f);
            if no_price {
                truth.push(format!("noprice: {root} sent as LIMIT without Price"));
            }
            continue;
        }
        let mut f = exec_hdr(&b, &root, None, next_exec(), "0", "0");
        f.extend([(151, qty.to_string()), (14, "0".into()), (6, "0".into()), (60, ts(t))]);
        push(&mut evs, t, false, f);
        if b.avgpx_bug {
            truth.push(format!("avgpx: {root} AvgPx reported as unweighted mean"));
        }

        let nfills = if stale { rng.range(3, 5) } else { rng.range(1, 5) } as usize;
        let replace_at = if stale { Some(0) } else if rng.chance(0.15) { Some(rng.range(0, nfills as u64 - 1) as usize) } else { None };
        let cancel_after = if stale { Some(1) } else if rng.chance(0.10) { Some(rng.range(0, nfills as u64 - 1) as usize) } else { None };
        let open_after = if rng.chance(0.04) { Some(rng.range(0, nfills as u64 - 1) as usize) } else { None };
        let mut current = root.clone();
        let mut nrep = 0;
        let mut ncxl = 0;
        let mut last_fill_ev: Option<usize> = None;

        for j in 0..nfills {
            if replace_at == Some(j) {
                t += rng.range(200, 3000);
                nrep += 1;
                let new_cl = format!("{root}-R{nrep}");
                let new_qty = if rng.chance(0.6) { b.qty + 100 * rng.range(1, 10) } else { (b.cum + 100 * rng.range(1, 5)).max(b.qty / 2 / 100 * 100).max(b.cum + 100) };
                let mut g: Vec<(u32, String)> = vec![(35, "G".into()), (37, order_id.clone()), (41, current.clone()), (11, new_cl.clone()), (21, "1".into())];
                g.extend([(55, sym.into()), (54, side.into()), (60, ts(t)), (38, new_qty.to_string()), (40, if limit { "2" } else { "1" }.into())]);
                if limit {
                    g.push((44, px(lim_px)));
                }
                push(&mut evs, t, true, g);
                if rng.chance(0.5) {
                    t += rng.range(1, 10);
                    let mut f = exec_hdr(&b, &new_cl, Some(&current), next_exec(), "E", "E");
                    f.extend([(151, b.leaves(false).to_string()), (14, b.cum.to_string()), (6, avg(b.avg())), (60, ts(t))]);
                    push(&mut evs, t, false, f);
                }
                t += rng.range(1, 20);
                b.qty = new_qty;
                b.replaced = true;
                if !b.leaves_bug && rng.chance(rate(Fault::LeavesReplace)) {
                    b.leaves_bug = true;
                    truth.push(format!("leaves: {root} LeavesQty stuck on pre-replace qty {} (new qty {new_qty})", b.orig_qty));
                }
                let os = if b.cum == 0 { "0" } else { "1" };
                let mut f = exec_hdr(&b, &new_cl, Some(&current), next_exec(), "5", os);
                f.extend([(151, b.leaves(false).to_string()), (14, b.cum.to_string()), (6, avg(b.avg())), (60, ts(t))]);
                push(&mut evs, t, false, f);
                current = new_cl;
            }

            // Fill
            t += rng.range(100, 5000);
            let remaining = b.qty - b.cum;
            if remaining == 0 {
                break;
            }
            let last = j == nfills - 1;
            let lq = if last { remaining } else { (((remaining as f64) * (0.2 + rng.f() * 0.4) / 100.0).round() as u64 * 100).clamp(100, remaining) };
            let lp = ((mid + (rng.f() - 0.5) * mid * 0.004) * 100.0).round() / 100.0;
            b.cum += lq;
            b.notional += lq as f64 * lp;
            b.lps.push(lp);
            let done = b.cum >= b.qty;
            let et = if v42 {
                if done {
                    "2"
                } else {
                    "1"
                }
            } else {
                "F"
            };
            let mut f = exec_hdr(&b, &current, None, next_exec(), et, if done { "2" } else { "1" });
            f.extend([(32, lq.to_string()), (31, px(lp)), (151, b.leaves(done).to_string()), (14, b.cum.to_string()), (6, avg(b.avg())), (60, ts(t))]);
            last_fill_ev = Some(push(&mut evs, t, false, f));
            if done {
                break;
            }

            if cancel_after == Some(j) {
                t += rng.range(200, 3000);
                ncxl += 1;
                let cxl = format!("{root}-C{ncxl}");
                let orig = if stale { root.clone() } else { current.clone() };
                let fx: Vec<(u32, String)> = vec![
                    (35, "F".into()),
                    (41, orig.clone()),
                    (37, order_id.clone()),
                    (11, cxl.clone()),
                    (55, sym.into()),
                    (54, side.into()),
                    (60, ts(t)),
                    (38, b.qty.to_string()),
                ];
                push(&mut evs, t, true, fx);
                t += rng.range(1, 20);
                if stale {
                    truth.push(format!("stale: {root} cancel {cxl} used OrigClOrdID={orig} instead of {current}"));
                    let os = if b.cum == 0 { "0" } else { "1" };
                    let r: Vec<(u32, String)> = vec![
                        (35, "9".into()),
                        (37, order_id.clone()),
                        (11, cxl),
                        (41, orig),
                        (39, os.into()),
                        (434, "1".into()),
                        (102, "1".into()),
                        (58, "Unknown order".into()),
                    ];
                    push(&mut evs, t, false, r);
                    continue;
                }
                if rng.chance(0.5) {
                    let mut f = exec_hdr(&b, &cxl, Some(&current), next_exec(), "6", "6");
                    f.extend([(151, b.leaves(false).to_string()), (14, b.cum.to_string()), (6, avg(b.avg())), (60, ts(t))]);
                    push(&mut evs, t, false, f);
                    t += rng.range(1, 10);
                }
                let mut f = exec_hdr(&b, &cxl, Some(&current), next_exec(), "4", "4");
                f.extend([(151, "0".into()), (14, b.cum.to_string()), (6, avg(b.avg())), (60, ts(t))]);
                push(&mut evs, t, false, f);
                last_fill_ev = None;
                break;
            }
            if open_after == Some(j) {
                last_fill_ev = None;
                break;
            }
        }
        let _ = last_fill_ev;
    }

    // Pick wire-level faults over broker fills that are not the last report of their order.
    let mut last_of_order = vec![usize::MAX; cfg.orders];
    for (k, e) in evs.iter().enumerate() {
        if !e.from_client {
            last_of_order[e.order] = k;
        }
    }
    for k in 0..evs.len() {
        if evs[k].from_client {
            continue;
        }
        let order = evs[k].order;
        let is_fill = evs[k].body.iter().any(|(t, _)| *t == 32);
        if is_fill && last_of_order[order] != k && rng.chance(rate(Fault::Gap)) {
            evs[k].fault = EvFault::Drop;
            truth.push(format!("gap: dropped fill {} of ORD{:06}", field(&evs[k].body, 17), order + 1));
        } else if is_fill && rng.chance(rate(Fault::DupFill)) {
            evs[k].fault = EvFault::Dup;
            truth.push(format!("dupfill: re-sent fill {} of ORD{:06} without PossDupFlag", field(&evs[k].body, 17), order + 1));
        } else if rng.chance(rate(Fault::Utf8Len)) {
            evs[k].fault = EvFault::Utf8;
            truth.push(format!("utf8: BodyLength counted in characters on {} (ORD{:06})", field(&evs[k].body, 17), order + 1));
        }
    }
    let mut dups = Vec::new();
    for e in &evs {
        if e.fault == EvFault::Dup {
            dups.push(Ev { t: e.t + rng.range(5, 400), order: e.order, sub: e.sub, from_client: false, body: e.body.clone(), fault: EvFault::None });
        }
    }
    evs.extend(dups);
    evs.sort_by_key(|e| (e.t, e.order, e.sub));

    // Emit with session framing.
    let (us, them) = ("BUYSIDE", "SELLSIDE");
    let mut seq_out = 0u64;
    let mut seq_in = 0u64;
    let mut log = String::new();
    let mut count = 0;
    let delim = cfg.delim;
    let bs = cfg.begin_string.clone();
    let emit = |log: &mut String, t: u64, client: bool, body: &[(u32, String)], fault: EvFault, seq: u64| {
        let (snd, tgt) = if client { (us, them) } else { (them, us) };
        let mut f: Vec<(u32, String)> = vec![body[0].clone(), (49, snd.into()), (56, tgt.into()), (34, seq.to_string()), (52, ts(t))];
        f.extend(body[1..].iter().cloned());
        let text = if fault == EvFault::Utf8 {
            f.push((58, "Exécution partielle confirmée".into()));
            encode_char_counted(&bs, &f, delim)
        } else {
            encode(&bs, &f, delim)
        };
        let stamp = ts(t);
        let _ = writeln!(log, "{} {} {}", &stamp[9..], if client { "OUT" } else { "IN " }, text);
    };
    let logon = |hb: bool| -> Vec<(u32, String)> {
        let mut v = vec![(35, "A".to_string()), (98, "0".into()), (108, "30".into())];
        if hb {
            v.push((141, "Y".into()));
        }
        v
    };
    seq_out += 1;
    emit(&mut log, 0, true, &logon(true), EvFault::None, seq_out);
    seq_in += 1;
    emit(&mut log, 3, false, &logon(true), EvFault::None, seq_in);
    count += 2;
    let mut next_hb = 30_000;
    let mut last_t = 0;
    for e in &evs {
        while e.t >= next_hb {
            seq_out += 1;
            emit(&mut log, next_hb, true, &[(35, "0".into())], EvFault::None, seq_out);
            seq_in += 1;
            emit(&mut log, next_hb + 2, false, &[(35, "0".into())], EvFault::None, seq_in);
            count += 2;
            next_hb += 30_000;
        }
        let seq = if e.from_client {
            seq_out += 1;
            seq_out
        } else {
            seq_in += 1;
            seq_in
        };
        last_t = e.t;
        if e.fault == EvFault::Drop {
            continue;
        }
        emit(&mut log, e.t, e.from_client, &e.body, e.fault, seq);
        count += 1;
    }
    seq_out += 1;
    emit(&mut log, last_t + 1000, true, &[(35, "5".into())], EvFault::None, seq_out);
    seq_in += 1;
    emit(&mut log, last_t + 1005, false, &[(35, "5".into())], EvFault::None, seq_in);
    count += 2;
    if cfg.dirty {
        log = dirty(&log, delim, &mut rng, &mut truth);
    }
    GenOutput { log, truth, messages: count }
}

const NOISE: [&str; 7] = [
    "INFO  [engine] session BUYSIDE->SELLSIDE heartbeat timer reset",
    "WARN  [store] fsync of message store took 41ms",
    "DEBUG [router] queue depth 3",
    "ERROR [risk] price band check slow (12ms) for ACME",
    "java.lang.IllegalStateException: order book cache miss",
    "    at com.example.fix.Session.dispatch(Session.java:412)",
    "    at com.example.fix.Acceptor.run(Acceptor.java:88)",
];

/// Make a clean log look like a real one copied out of an application log:
/// noise lines, CRLF, mixed delimiter spellings, JSON-wrapped lines, trailing
/// text, two messages on one line, and a few lines cut off mid-message.
fn dirty(log: &str, delim: u8, rng: &mut Rng, truth: &mut Vec<String>) -> String {
    let d = delim as char;
    let mut out = String::with_capacity(log.len() * 11 / 10);
    let mut out_line = 0usize;
    let mut carry: Option<String> = None;
    let lines: Vec<&str> = log.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if rng.chance(0.03) {
            let n = NOISE[rng.range(0, NOISE.len() as u64 - 1) as usize];
            out.push_str(&format!("{} {n}\r\n", &line[..12]));
            out_line += 1;
        }
        let (prefix, msg) = line.split_at(line.find("8=FIX").unwrap_or(0));
        let style = rng.range(0, 9);
        let mut msg = match style {
            0 => msg.replace(d, "^A"),
            1 => msg.replace(d, "<SOH>"),
            2 => msg.replace(d, "\x01"),
            _ => msg.to_string(),
        };
        let is_last = i + 1 == lines.len();
        if !is_last && i > 2 && rng.chance(0.0015) {
            let cut = rng.range(25, (msg.len() as u64).saturating_sub(10).max(26)) as usize;
            let cut = (0..=cut.min(msg.len())).rev().find(|c| msg.is_char_boundary(*c)).unwrap_or(0);
            msg.truncate(cut);
            truth.push(format!("truncated: log line {} cut off after {cut} bytes", out_line + 1));
        }
        let mut text = if style == 3 {
            let json = msg.replace(d, "\\u0001").replace('"', "\\\"");
            format!("{{\"ts\":\"{}\",\"dir\":\"{}\",\"msg\":\"{json}\"}}", prefix.get(..12).unwrap_or(""), prefix.get(13..16).unwrap_or("").trim())
        } else {
            format!("{prefix}{msg}")
        };
        if rng.chance(0.02) {
            text.push_str(&format!(" (latency {}us)", rng.range(80, 900)));
        }
        if let Some(prev) = carry.take() {
            out.push_str(&format!("{prev} {}\r\n", text.trim_start_matches(|c: char| c != '8')));
            out_line += 1;
            continue;
        }
        if !is_last && rng.chance(0.004) && !text.starts_with('{') && !msg.is_empty() {
            carry = Some(text);
            continue;
        }
        out.push_str(&text);
        out.push_str("\r\n");
        out_line += 1;
        if rng.chance(0.03) {
            // Logged twice by a second appender.
            out.push_str(&text);
            out.push_str("\r\n");
            out_line += 1;
        }
    }
    if let Some(prev) = carry {
        out.push_str(&prev);
        out.push_str("\r\n");
    }
    out
}

fn field(body: &[(u32, String)], tag: u32) -> String {
    body.iter().find(|(t, _)| *t == tag).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// Like `encode`, but with BodyLength counted in characters (the injected bug).
fn encode_char_counted(begin_string: &str, fields: &[(u32, String)], delim: u8) -> String {
    let d = delim as char;
    let mut body = String::new();
    for (t, v) in fields {
        body.push_str(&format!("{t}={v}{d}"));
    }
    let mut msg = format!("8={begin_string}{d}9={}{d}{body}", body.chars().count());
    let sum: u32 = msg.bytes().map(|b| if b == delim { 1 } else { b as u32 }).sum();
    msg.push_str(&format!("10={:03}{d}", sum % 256));
    msg
}
