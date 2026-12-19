//! The web report. Rust works out everything the page shows (causes in plain
//! English, examples, evidence strength, every message as a row, every order,
//! malformed messages with byte spans, sequence gaps, the field guide) and
//! embeds it as JSON in `report.html`, which renders it.

use crate::dict::{Dictionary, Entry, Severity};
use crate::lifecycle::{flow_of, Finding, Kind, Replay};
use crate::msg::RawMessage;
use crate::rootcause::{cause_of, rank, Cause, Ranked};
use crate::validate::Validated;
use std::collections::{BTreeMap, HashMap, HashSet};

const TEMPLATE: &str = include_str!("report.html");
const MAX_MALFORMED: usize = 1500;

pub struct PageOpts<'a> {
    pub source: &'a str,
    /// Served by `fixdiag serve`: show the "Choose logs" link.
    pub served: bool,
}

/// JSON string literal, safe inside a <script> element.
pub fn js(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '<' => o.push_str("\\u003c"),
            '>' => o.push_str("\\u003e"),
            '&' => o.push_str("\\u0026"),
            '\u{2028}' => o.push_str("\\u2028"),
            '\u{2029}' => o.push_str("\\u2029"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn sev_code(s: Severity) -> u8 {
    match s {
        Severity::Error => 2,
        Severity::Warning => 1,
        Severity::Info => 0,
    }
}

fn time_of(m: &RawMessage) -> String {
    m.get(52).and_then(|t| t.split_once('-')).map(|(_, t)| t.to_string()).unwrap_or_default()
}

/// Who is who: the side that sends ExecutionReports is the broker.
fn parties(msgs: &[RawMessage]) -> (String, String) {
    let mut broker: HashMap<&str, usize> = HashMap::new();
    let mut client: HashMap<&str, usize> = HashMap::new();
    for m in msgs {
        match (m.get(35), m.get(49)) {
            (Some("8") | Some("9"), Some(s)) => *broker.entry(s).or_default() += 1,
            (Some("D") | Some("F") | Some("G"), Some(s)) => *client.entry(s).or_default() += 1,
            _ => {}
        }
    }
    let top = |m: HashMap<&str, usize>, d: &str| m.into_iter().max_by_key(|(_, n)| *n).map(|(s, _)| s.to_string()).unwrap_or(d.into());
    (top(client, "the client"), top(broker, "the broker"))
}

struct Words {
    title: String,
    risk: &'static str,
    explain: String,
    signature: &'static str,
}

fn words(c: &Ranked, r: &Replay, client: &str, broker: &str) -> Words {
    let fs: Vec<&Finding> = c.findings.iter().map(|&i| &r.findings[i]).collect();
    let any = |p: &dyn Fn(&Finding) -> bool| fs.iter().any(|f| p(f));
    let senders: Vec<String> = {
        let mut v: Vec<String> = fs.iter().map(|f| f.flow.split("->").next().unwrap_or("?").to_string()).collect();
        v.sort();
        v.dedup();
        v
    };
    let sender = senders.join(" and ");
    match c.cause {
        Cause::MissedInbound => Words {
            title: format!("{broker}'s execution reports went missing"),
            risk: "position risk",
            explain: format!(
                "{broker} sent messages that never reached {client}: MsgSeqNum skips and nothing was resent. The fills in them still happened, so CumQty jumps on the next report for each order, and the position you see is short until then."
            ),
            signature: "a CumQty jump right after a sequence gap on the same session",
        },
        Cause::UnflaggedResend => Words {
            title: format!("{broker} sends the same execution twice"),
            risk: "position risk",
            explain: format!(
                "{broker} reported the same fill twice as if it were new, without PossDupFlag. Whoever counts both believes it holds too much. The quantity you hold, or still have open, may be wrong."
            ),
            signature: "an ExecID already seen, or an overfill after one",
        },
        Cause::AvgPxCalc => {
            let mean = any(&|f| f.tags.simple_mean);
            Words {
                title: if mean {
                    format!("{broker} averages fill prices without weighting by quantity")
                } else {
                    format!("{broker}'s AvgPx doesn't match its fills")
                },
                risk: "price risk",
                explain: if mean {
                    format!("{broker}'s AvgPx is the plain average of LastPx, ignoring how much filled at each price. CumQty is right; the average price you book, report and bill on is not.")
                } else {
                    format!("{broker}'s AvgPx differs from Σ(LastQty × LastPx) / CumQty while the quantities reconcile. The average price you book is off.")
                },
                signature: "an AvgPx equal to the unweighted mean of LastPx",
            }
        }
        Cause::LeavesNotRecomputed => Words {
            title: format!("{broker} computes LeavesQty from the OrderQty before the replace"),
            risk: "position risk",
            explain: format!(
                "After a cancel/replace, {broker} keeps working out LeavesQty from the old OrderQty. Anything that trusts LeavesQty sees the wrong amount still working, and may send more or less than intended."
            ),
            signature: "a LeavesQty equal to the old OrderQty minus CumQty",
        },
        Cause::ClientChain => Words {
            title: format!("{client} cancels or replaces with an out-of-date ClOrdID"),
            risk: "order risk",
            explain: format!(
                "{client} sent requests whose OrigClOrdID points at a ClOrdID that was already replaced. {broker} rejects them as unknown, so the order keeps working after you meant to stop or change it."
            ),
            signature: "an OrigClOrdID that is not the live ClOrdID of the chain",
        },
        Cause::Encoding => {
            let mb = any(&|f| f.tags.multibyte);
            Words {
                title: if mb {
                    format!("{sender} counts BodyLength in characters, not bytes")
                } else {
                    format!("{sender} sends messages with a wrong BodyLength or CheckSum")
                },
                risk: "message risk",
                explain: if mb {
                    format!("Every message from {sender} that contains an accented character is a few bytes longer than its BodyLength says. A strict FIX engine treats those as garbled and drops them, so they never arrive.")
                } else {
                    format!("Some messages from {sender} fail the BodyLength or CheckSum check. A FIX engine drops those as garbled.")
                },
                signature: "a BodyLength short by exactly the extra UTF-8 bytes",
            }
        }
        Cause::MessageConstruction => Words {
            title: format!("{sender} sends messages that break the FIX spec"),
            risk: "message risk",
            explain: format!("{sender} sends messages missing fields the dictionary requires, or with invalid values or broken repeating groups. They are rejected, so the orders behind them never start."),
            signature: "",
        },
        Cause::CounterpartyState => Words {
            title: format!("{broker}'s order states don't add up"),
            risk: "position risk",
            explain: format!("{broker}'s OrdStatus, LeavesQty or CumQty disagree with the fills, and nothing more specific explains it. Open an affected order below and compare each report with the one before."),
            signature: "",
        },
        Cause::OutboundGap => Words {
            title: format!("{client}'s own messages skip sequence numbers"),
            risk: "message risk",
            explain: format!("{client}'s outbound MsgSeqNum skips. Those messages were never sent, so {broker} never saw them."),
            signature: "",
        },
        Cause::Unanswered => Words {
            title: format!("{broker} leaves requests unanswered"),
            risk: "order risk",
            explain: format!("By the end of the log {broker} had not answered some new orders, cancels or replaces, and no gap explains it. Their state is unknown."),
            signature: "",
        },
        Cause::LogDamage => Words {
            title: "The log file has cut-off lines".into(),
            risk: "log quality",
            explain: "Some lines in this log are cut off mid-message. The findings listed here come from the text that is missing, not from either side of the session. Get a clean copy before trusting anything near these lines.".into(),
            signature: "a finding right after a cut-off line for the same order",
        },
    }
}

fn strength(c: &Ranked) -> (u8, &'static str) {
    let n = c.findings.len();
    let ratio = if n > 0 { c.signatures as f64 / n as f64 } else { 0.0 };
    if ratio >= 0.5 && n >= 3 || c.orders.len() >= 10 && ratio >= 0.3 {
        (4, "strong evidence")
    } else if ratio >= 0.25 || n >= 10 {
        (3, "good evidence")
    } else if n >= 3 {
        (2, "some evidence")
    } else {
        (1, "weak evidence")
    }
}

pub fn html_report(dict: &Dictionary, msgs: &[RawMessage], vals: &[Validated], r: &Replay, opts: &PageOpts) -> String {
    let ranked = rank(r);
    let (client, broker) = parties(msgs);
    let only_log = ranked.iter().all(|c| c.cause == Cause::LogDamage);
    let mut cause_idx = HashMap::new();
    for (i, c) in ranked.iter().enumerate() {
        cause_idx.insert(c.cause, i);
    }
    let fcause: Vec<i64> = r.findings.iter().map(|f| cause_of(f, r).and_then(|c| cause_idx.get(&c)).map(|i| *i as i64).unwrap_or(-1)).collect();

    // Rows: one per message.
    let mut row_sev = vec![0u8; msgs.len()];
    for (k, v) in vals.iter().enumerate() {
        row_sev[k] = v.issues.iter().map(|i| sev_code(i.severity)).max().unwrap_or(0);
    }
    for f in &r.findings {
        row_sev[f.msg] = row_sev[f.msg].max(sev_code(f.severity));
    }
    let tags = [35u32, 34, 11, 41, 37, 150, 39, 32, 31, 14, 151, 6, 38, 54, 55, 44, 40, 58, 102, 103, 17];
    let mut rows = Vec::with_capacity(msgs.len());
    for (k, m) in msgs.iter().enumerate() {
        let mut cells = vec![m.line.to_string(), js(&time_of(m)), js(m.get(49).unwrap_or("?")), js(m.get(56).unwrap_or("?"))];
        for t in tags {
            cells.push(js(m.get(t).unwrap_or("")));
        }
        let pd = m.get(43) == Some("Y") || m.get(97) == Some("Y");
        cells.push(if pd { "1".into() } else { "0".into() });
        cells.push(row_sev[k].to_string());
        cells.push(if m.truncated { "1".into() } else { "0".into() });
        rows.push(format!("[{}]", cells.join(",")));
    }

    // Orders.
    let mut notes: Vec<BTreeMap<usize, Vec<String>>> = vec![BTreeMap::new(); r.orders.len()];
    for f in &r.findings {
        if let Some(o) = f.order {
            notes[o].entry(f.msg).or_default().push(format!("[{},{}]", sev_code(f.severity), js(&f.text)));
        }
    }
    let orders: Vec<String> = r
        .orders
        .iter()
        .enumerate()
        .map(|(o, ord)| {
            let mut hist = ord.history.clone();
            hist.extend(notes[o].keys().copied());
            hist.sort();
            hist.dedup();
            let ids: Vec<String> = ord.clordids.iter().map(|c| js(c)).collect();
            let oid = hist.iter().find_map(|&k| msgs[k].get(37)).unwrap_or("");
            let n: Vec<String> = notes[o].iter().map(|(k, v)| format!("\"{k}\":[{}]", v.join(","))).collect();
            format!(
                "{{\"ids\":[{}],\"oid\":{},\"rows\":[{}],\"state\":{},\"qty\":{},\"cum\":{},\"notes\":{{{}}}}}",
                ids.join(","),
                js(oid),
                hist.iter().map(|k| k.to_string()).collect::<Vec<_>>().join(","),
                js(ord.state.name()),
                ord.qty,
                ord.cum,
                n.join(",")
            )
        })
        .collect();

    // Causes.
    let causes: Vec<String> = ranked
        .iter()
        .enumerate()
        .map(|(ci, c)| {
            let w = words(c, r, &client, &broker);
            let (lvl, label) = strength(c);
            let mut fids = c.findings.clone();
            fids.sort_by_key(|&i| r.findings[i].msg);
            let first = r.findings[fids[0]].msg;
            // Best example: a signature finding if there is one, else the first.
            let best = fids
                .iter()
                .copied()
                .find(|&i| {
                    let t = &r.findings[i].tags;
                    t.simple_mean || t.stale_qty || t.after_dup || t.multibyte || t.log_damage || (t.gap.is_some() && r.findings[i].kind != Kind::SeqGap)
                })
                .unwrap_or(fids[0]);
            let bf = &r.findings[best];
            let mut ex: Vec<String> = Vec::new();
            if let Some(o) = bf.order {
                if let Some(&prev) = r.orders[o].history.iter().filter(|&&h| h < bf.msg && !msgs[h].truncated).max() {
                    ex.push(format!("[{prev},null]"));
                }
            } else if let Some(g) = bf.tags.gap {
                let _ = g;
            }
            ex.push(format!("[{},{}]", bf.msg, js(&bf.text)));
            let mut affected: Vec<usize> = Vec::new();
            let mut seen = HashSet::new();
            for &i in &fids {
                if let Some(o) = r.findings[i].order {
                    if seen.insert(o) && affected.len() < 60 {
                        affected.push(o);
                    }
                }
            }
            let fr: Vec<String> = fids.iter().map(|&i| r.findings[i].msg.to_string()).collect();
            let side = c.cause == Cause::LogDamage && !only_log;
            let sure = format!(
                "{} of {} findings carry this cause's signature{}. {} Score {:.1}: each finding counts 3 if it is an error and 1 if a warning, doubled when it carries the signature, plus 1.5 for every affected order.",
                c.signatures,
                c.findings.len(),
                if w.signature.is_empty() { String::new() } else { format!(" ({})", w.signature) },
                if side {
                    "Damage to the log is listed apart from session problems and takes no share from them.".to_string()
                } else {
                    format!("It explains {:.0}% of the evidence against the session.", c.confidence * 100.0)
                },
                c.score
            );
            let _ = ci;
            format!(
                "{{\"title\":{},\"risk\":{},\"lvl\":{lvl},\"label\":{},\"n\":{},\"orders\":{},\"score\":{:.1},\"conf\":{:.4},\"log\":{side},\"explain\":{},\"next\":{},\"sure\":{},\"first\":{first},\"ex\":[{}],\"affected\":[{}],\"frows\":[{}],\"plain\":{}}}",
                js(&w.title),
                js(w.risk),
                js(label),
                c.findings.len(),
                c.orders.len(),
                c.score,
                c.confidence,
                js(&w.explain),
                js(c.cause.next_step()),
                js(&sure),
                ex.join(","),
                affected.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(","),
                fr.join(","),
                js(c.cause.title())
            )
        })
        .collect();

    // Start here: the first error that a real (non-log) cause explains.
    let start = r
        .findings
        .iter()
        .enumerate()
        .filter(|(i, f)| f.severity == Severity::Error && fcause[*i] >= 0 && ranked[fcause[*i] as usize].cause != Cause::LogDamage)
        .min_by_key(|(_, f)| f.msg)
        .map(|(i, f)| format!("{{\"row\":{},\"text\":{},\"cause\":{}}}", f.msg, js(&f.text), fcause[i]))
        .unwrap_or_else(|| "null".into());

    let findings: Vec<String> = r
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| {
            format!(
                "[{},{},{},{},{},{}]",
                f.msg,
                f.order.map(|o| o as i64).unwrap_or(-1),
                fcause[i],
                sev_code(f.severity),
                js(f.kind.name()),
                js(&f.text)
            )
        })
        .collect();

    // Malformed messages.
    let mut malformed = Vec::new();
    for (k, v) in vals.iter().enumerate() {
        if v.issues.iter().all(|i| i.severity == Severity::Info) || malformed.len() >= MAX_MALFORMED {
            continue;
        }
        let m = &msgs[k];
        let fields: Vec<String> = m
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let worst = v.issues_for(i).map(|x| sev_code(x.severity)).max().unwrap_or(0);
                let name = f.tag.map(|t| dict.name(t)).unwrap_or_else(|| "?".into());
                let desc = f.tag.and_then(|t| dict.enum_desc(t, &f.value)).unwrap_or("");
                format!("[{},{},{},{},{},{},{worst}]", js(&f.tag_text), js(&name), js(&f.value), js(desc), f.start, f.end)
            })
            .collect();
        let issues: Vec<String> = v
            .issues
            .iter()
            .map(|x| format!("[{},{},{}]", sev_code(x.severity), x.field.map(|i| i as i64).unwrap_or(-1), js(&x.text)))
            .collect();
        malformed.push(format!(
            "{{\"row\":{k},\"wire\":{},\"fields\":[{}],\"issues\":[{}]}}",
            js(&m.display_text()),
            fields.join(","),
            issues.join(",")
        ));
    }

    // Sequence gaps.
    let gaps: Vec<String> = r
        .gaps
        .iter()
        .enumerate()
        .map(|(gi, g)| {
            let mut os: Vec<usize> = r.findings.iter().filter(|f| f.tags.gap == Some(gi) && f.kind != Kind::SeqGap).filter_map(|f| f.order).collect();
            os.sort();
            os.dedup();
            let status = if g.missing.is_empty() {
                "recovered by resend"
            } else if g.log_damage {
                "probably a cut-off line in the log"
            } else if g.missing.len() < (g.to - g.from + 1) as usize {
                "partly resent"
            } else {
                "never resent"
            };
            format!(
                "{{\"row\":{},\"flow\":{},\"from\":{},\"to\":{},\"missing\":{},\"status\":{},\"orders\":[{}]}}",
                g.msg,
                js(&g.flow),
                g.from,
                g.to,
                g.missing.len(),
                js(status),
                os.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(",")
            )
        })
        .collect();

    // Field guide.
    let mut fields: Vec<_> = dict.fields.values().collect();
    fields.sort_by_key(|f| f.tag);
    let fg: Vec<String> = fields
        .iter()
        .map(|f| {
            let en: Vec<String> = f.enums.iter().map(|(v, d)| format!("[{},{}]", js(v), js(d))).collect();
            let ty = format!("{:?}", f.ftype).to_uppercase();
            format!("[{},{},{},[{}]]", f.tag, js(&f.name), js(&ty), en.join(","))
        })
        .collect();
    let mut mdefs: Vec<_> = dict.messages.values().collect();
    mdefs.sort_by(|a, b| a.msgtype.cmp(&b.msgtype));
    fn req(l: &crate::dict::Layout, out: &mut Vec<u32>) {
        for e in &l.entries {
            if e.required() {
                out.push(e.tag());
            }
            if let Entry::Group(g) = e {
                if g.required {
                    req(&g.layout, out);
                }
            }
        }
    }
    let mg: Vec<String> = mdefs
        .iter()
        .map(|m| {
            let mut rq = Vec::new();
            req(&m.layout, &mut rq);
            let rules: Vec<String> = m
                .rules
                .iter()
                .map(|ru| {
                    let w = if ru.values.is_empty() { dict.name(ru.when) } else { format!("{} = {}", dict.name(ru.when), ru.values.join(" or ")) };
                    let mut s = format!("When {w}: ");
                    if !ru.require.is_empty() {
                        s.push_str(&format!("{} required", ru.require.iter().map(|t| dict.name(*t)).collect::<Vec<_>>().join(", ")));
                    }
                    if !ru.forbid.is_empty() {
                        s.push_str(&format!("{} not allowed", ru.forbid.iter().map(|t| dict.name(*t)).collect::<Vec<_>>().join(", ")));
                    }
                    js(&s)
                })
                .collect();
            format!(
                "[{},{},[{}],[{}]]",
                js(&m.msgtype),
                js(&m.name),
                rq.iter().map(|t| t.to_string()).collect::<Vec<_>>().join(","),
                rules.join(",")
            )
        })
        .collect();

    let s = &r.stats;
    let h = &r.hygiene;
    let expired = r.orders.iter().filter(|o| matches!(o.state, crate::lifecycle::State::Expired | crate::lifecycle::State::DoneForDay)).count();
    let versions: Vec<String> = if h.versions.is_empty() { vec![js(&dict.begin_string)] } else { h.versions.iter().map(|v| js(v)).collect() };
    let noise: Vec<String> = h.noise_samples.iter().map(|(l, t)| format!("[{l},{}]", js(t))).collect();
    let mut j = String::with_capacity(rows.len() * 160);
    j.push('{');
    j.push_str(&format!(
        "\"source\":{},\"served\":{},\"versions\":[{}],\"client\":{},\"broker\":{},",
        js(opts.source),
        opts.served,
        versions.join(","),
        js(&client),
        js(&broker)
    ));
    j.push_str(&format!(
        "\"stats\":{{\"messages\":{},\"orders\":{},\"filled\":{},\"canceled\":{},\"expired\":{expired},\"rejected\":{},\"open\":{},\"replaced\":{},\"ignored\":{},\"repeated\":{},\"truncated\":{},\"flows\":[{}]}},",
        s.messages,
        s.orders,
        s.filled,
        s.canceled,
        s.rejected,
        s.open,
        s.replaced,
        h.noise_lines + h.blank_lines,
        h.repeated,
        h.truncated,
        s.flows.iter().map(|f| js(f)).collect::<Vec<_>>().join(",")
    ));
    j.push_str(&format!("\"hygiene\":{{\"summary\":{},\"noise\":[{}]}},", js(&h.summary()), noise.join(",")));
    j.push_str(&format!("\"causes\":[{}],\n\"start\":{start},\n", causes.join(",\n")));
    j.push_str(&format!("\"findings\":[{}],\n", findings.join(",\n")));
    j.push_str(&format!("\"gaps\":[{}],\n", gaps.join(",\n")));
    j.push_str(&format!("\"malformed\":[{}],\n", malformed.join(",\n")));
    j.push_str(&format!("\"fieldGuide\":[{}],\"msgGuide\":[{}],\n", fg.join(","), mg.join(",")));
    j.push_str(&format!("\"orders\":[{}],\n", orders.join(",\n")));
    j.push_str(&format!("\"rows\":[{}]", rows.join(",\n")));
    j.push('}');
    let _ = flow_of;
    TEMPLATE.replacen("/*__DATA__*/{}", &j, 1).replace("__SOURCE__", &esc(opts.source))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
