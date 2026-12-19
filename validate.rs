//! Message validation against a compiled dictionary: framing, BodyLength,
//! CheckSum, field types and enums, required and conditionally required fields,
//! and repeating groups (including nested groups and count mismatches).

use crate::dict::{Dictionary, Entry, FieldType, GroupDef, Layout, MessageDef, Severity};
use crate::msg::RawMessage;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct Issue {
    pub severity: Severity,
    pub code: &'static str,
    /// Index into `RawMessage::fields` the issue points at, if any.
    pub field: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub enum Node {
    Field(usize),
    Group { field: usize, instances: Vec<Vec<Node>> },
}

#[derive(Debug, Clone)]
pub struct Validated {
    pub msgtype: Option<String>,
    pub nodes: Vec<Node>,
    pub issues: Vec<Issue>,
}

impl Validated {
    pub fn count(&self, s: Severity) -> usize {
        self.issues.iter().filter(|i| i.severity == s).count()
    }
    pub fn has_errors(&self) -> bool {
        self.count(Severity::Error) > 0
    }
    pub fn issues_for(&self, field: usize) -> impl Iterator<Item = &Issue> {
        self.issues.iter().filter(move |i| i.field == Some(field))
    }
}

struct Walker<'a> {
    dict: &'a Dictionary,
    raw: &'a RawMessage,
    issues: Vec<Issue>,
    i: usize,
}

impl<'a> Walker<'a> {
    fn issue(&mut self, severity: Severity, code: &'static str, field: Option<usize>, text: String) {
        self.issues.push(Issue { severity, code, field, text });
    }
    fn label(&self, tag: u32) -> String {
        self.dict.label(tag)
    }

    fn walk_top(&mut self, msg: Option<&MessageDef>) -> (Vec<Node>, HashMap<u32, usize>) {
        let n = self.raw.fields.len();
        let mut nodes = Vec::new();
        let mut seen: HashMap<u32, usize> = HashMap::new();
        let mut phase = 0u8;
        while self.i < n {
            let idx = self.i;
            let Some(tag) = self.raw.fields[idx].tag else {
                nodes.push(Node::Field(idx));
                self.i += 1;
                continue;
            };
            let (entry, ph) = if let Some(e) = self.dict.header.get(tag) {
                (Some(e), 0u8)
            } else if let Some(e) = msg.and_then(|m| m.layout.get(tag)) {
                (Some(e), 1)
            } else if let Some(e) = self.dict.trailer.get(tag) {
                (Some(e), 2)
            } else {
                (None, 1)
            };
            if entry.is_some() && ph < phase {
                let where_ = if phase == 2 { "after CheckSum(10)" } else { "after body fields" };
                let what = if ph == 0 { "a header field" } else { "a body field" };
                self.issue(Severity::Error, "OutOfOrder", Some(idx), format!("{} is {what} but appears {where_}", self.label(tag)));
            }
            phase = phase.max(ph);
            if let Some(prev) = seen.get(&tag) {
                let t = format!("{} appears more than once (first as field #{})", self.label(tag), prev + 1);
                self.issue(Severity::Error, "DuplicateTag", Some(idx), t);
            } else {
                seen.insert(tag, idx);
            }
            match entry {
                None => {
                    if self.dict.fields.contains_key(&tag) {
                        if let Some(m) = msg {
                            let t = match group_owning(&m.layout, tag) {
                                Some(g) => format!(
                                    "{} belongs inside the {} group but appears outside it",
                                    self.label(tag),
                                    self.label(g)
                                ),
                                None => format!("{} is not defined for {}", self.label(tag), m.name),
                            };
                            self.issue(Severity::Error, "TagNotInMessage", Some(idx), t);
                        }
                    } else {
                        self.issue(Severity::Error, "UndefinedTag", Some(idx), format!("tag {tag} is not in the {} dictionary", self.dict.begin_string));
                    }
                    nodes.push(Node::Field(idx));
                    self.i += 1;
                }
                Some(Entry::Field { .. }) => {
                    nodes.push(Node::Field(idx));
                    self.i += 1;
                }
                Some(Entry::Group(g)) => {
                    let node = self.walk_group(g, idx);
                    nodes.push(node);
                }
            }
        }
        (nodes, seen)
    }

    fn walk_group(&mut self, g: &GroupDef, count_idx: usize) -> Node {
        let n = self.raw.fields.len();
        self.i = count_idx + 1;
        let declared: Option<usize> = self.raw.fields[count_idx].value.parse().ok();
        let delim = g.delim();
        let mut instances = Vec::new();
        if let Some(t) = self.raw.fields.get(self.i).and_then(|f| f.tag) {
            if t != delim && g.layout.contains(t) {
                let msg = format!(
                    "each {} instance must start with {}; found {}",
                    self.dict.name(g.count_tag),
                    self.label(delim),
                    self.label(t)
                );
                self.issue(Severity::Error, "GroupDelimiter", Some(self.i), msg);
                instances.push(self.walk_instance(g, 1));
            }
        }
        while self.i < n && self.raw.fields[self.i].tag == Some(delim) {
            let k = instances.len() + 1;
            instances.push(self.walk_instance(g, k));
        }
        if let Some(d) = declared {
            if d != instances.len() {
                let msg = format!("{}={d} but {} instance(s) follow", self.label(g.count_tag), instances.len());
                self.issue(Severity::Error, "GroupCount", Some(count_idx), msg);
            }
        }
        Node::Group { field: count_idx, instances }
    }

    fn walk_instance(&mut self, g: &GroupDef, k: usize) -> Vec<Node> {
        let n = self.raw.fields.len();
        let start = self.i;
        let mut seen = HashSet::new();
        let mut nodes = Vec::new();
        let mut first = true;
        while self.i < n {
            let idx = self.i;
            let Some(tag) = self.raw.fields[idx].tag else { break };
            if !first && tag == g.delim() {
                break;
            }
            let Some(entry) = g.layout.get(tag) else { break };
            first = false;
            if !seen.insert(tag) {
                let msg = format!("{} repeated inside {} instance #{k}", self.label(tag), self.dict.name(g.count_tag));
                self.issue(Severity::Error, "RepeatedInGroup", Some(idx), msg);
            }
            match entry {
                Entry::Field { .. } => {
                    nodes.push(Node::Field(idx));
                    self.i += 1;
                }
                Entry::Group(sub) => {
                    let node = self.walk_group(sub, idx);
                    nodes.push(node);
                }
            }
        }
        for e in &g.layout.entries {
            if e.required() && !seen.contains(&e.tag()) {
                let msg = format!("{} instance #{k} is missing required {}", self.dict.name(g.count_tag), self.label(e.tag()));
                self.issue(Severity::Error, "MissingInGroup", Some(start), msg);
            }
        }
        nodes
    }
}

fn group_owning(layout: &Layout, tag: u32) -> Option<u32> {
    for e in &layout.entries {
        if let Entry::Group(g) = e {
            if g.layout.contains(tag) {
                return Some(g.count_tag);
            }
            if let Some(t) = group_owning(&g.layout, tag) {
                return Some(t);
            }
        }
    }
    None
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let mut parts = s.splitn(2, '.');
    let a = parts.next().unwrap_or("");
    let b = parts.next();
    match b {
        None => all_digits(a),
        Some(b) => (a.is_empty() || all_digits(a)) && (b.is_empty() || all_digits(b)) && !(a.is_empty() && b.is_empty()),
    }
}

fn num(s: &str, r: std::ops::Range<usize>) -> Option<u32> {
    s.get(r).filter(|x| all_digits(x)).and_then(|x| x.parse().ok())
}

fn is_date(s: &str) -> bool {
    s.len() == 8
        && num(s, 0..4).is_some()
        && num(s, 4..6).is_some_and(|m| (1..=12).contains(&m))
        && num(s, 6..8).is_some_and(|d| (1..=31).contains(&d))
}

fn is_time(s: &str) -> bool {
    if s.len() < 8 || &s[2..3] != ":" || &s[5..6] != ":" {
        return false;
    }
    let ok = num(s, 0..2).is_some_and(|h| h < 24) && num(s, 3..5).is_some_and(|m| m < 60) && num(s, 6..8).is_some_and(|x| x <= 60);
    if !ok {
        return false;
    }
    match &s[8..] {
        "" => true,
        frac => frac.starts_with('.') && (2..=10).contains(&frac.len()) && all_digits(&frac[1..]),
    }
}

/// Returns a description of what is wrong with `v`, or None if it is valid.
pub fn check_value(ftype: &FieldType, enums: &[(String, String)], v: &str) -> Option<String> {
    use FieldType::*;
    if v.is_empty() {
        return Some("value is empty".into());
    }
    let type_err = match ftype {
        Int => {
            let d = v.strip_prefix('-').unwrap_or(v);
            (!all_digits(d)).then_some("expected an integer")
        }
        Length | NumInGroup | SeqNum | TagNum => (!all_digits(v)).then_some("expected a non-negative integer"),
        DayOfMonth => (!num(v, 0..v.len()).is_some_and(|d| (1..=31).contains(&d))).then_some("expected a day of month 1-31"),
        Float | Qty | Price | PriceOffset | Amt | Percentage => (!is_decimal(v)).then_some("expected a decimal number"),
        Char => (v.chars().count() != 1).then_some("expected a single character"),
        Boolean => (v != "Y" && v != "N").then_some("expected Y or N"),
        Currency => (v.len() != 3).then_some("expected a 3-letter ISO 4217 code"),
        UtcTimestamp => {
            let ok = v.len() >= 17 && &v[8..9] == "-" && is_date(&v[..8]) && is_time(&v[9..]);
            (!ok).then_some("expected YYYYMMDD-HH:MM:SS[.sss]")
        }
        UtcTimeOnly => (!is_time(v)).then_some("expected HH:MM:SS[.sss]"),
        UtcDateOnly | LocalMktDate => (!is_date(v)).then_some("expected YYYYMMDD"),
        MonthYear => (!(v.len() >= 6 && num(v, 0..6).is_some())).then_some("expected YYYYMM[DD|wN]"),
        Str | MultipleValueString | Exchange | Data | Other(_) => None,
    };
    if let Some(e) = type_err {
        return Some(format!("'{v}' is invalid: {e}"));
    }
    if !enums.is_empty() {
        let values: Vec<&str> = if *ftype == MultipleValueString { v.split(' ').collect() } else { vec![v] };
        for x in values {
            if !enums.iter().any(|(e, _)| e == x) {
                let allowed: Vec<String> = enums.iter().map(|(e, d)| format!("{e}={d}")).collect();
                let shown = if allowed.len() > 8 { format!("{} ...", allowed[..8].join(", ")) } else { allowed.join(", ") };
                return Some(format!("'{x}' is not a valid value (allowed: {shown})"));
            }
        }
    }
    None
}

pub fn validate(dict: &Dictionary, raw: &RawMessage) -> Validated {
    let mut w = Walker { dict, raw, issues: Vec::new(), i: 0 };
    for (idx, p) in &raw.problems {
        w.issue(Severity::Error, "Malformed", *idx, p.clone());
    }
    let f = &raw.fields;

    // Framing: 8, 9, 35 first and in that order, 10 last.
    for (pos, tag) in [(0usize, 8u32), (1, 9), (2, 35)] {
        if f.get(pos).and_then(|x| x.tag) != Some(tag) {
            let msg = format!("{} must be field #{} of every message", dict.label(tag), pos + 1);
            let at = raw.find(tag).or(Some(pos.min(f.len().saturating_sub(1))));
            w.issue(Severity::Error, "Framing", at, msg);
        }
    }
    if f.last().and_then(|x| x.tag) != Some(10) {
        w.issue(Severity::Error, "Framing", f.len().checked_sub(1), "CheckSum(10) must be the last field".into());
    }
    if let Some(i) = raw.find(8) {
        if f[i].value != dict.begin_string {
            let msg = format!("BeginString(8)={} but the dictionary is {}", f[i].value, dict.begin_string);
            w.issue(Severity::Error, "BeginString", Some(i), msg);
        }
    }

    // BodyLength.
    if let (Some(i), Some(actual)) = (raw.find(9), raw.computed_body_length()) {
        match f[i].value.parse::<usize>() {
            Ok(declared) if declared != actual => {
                let mut msg = format!("BodyLength(9)={declared} but the body is {actual} bytes");
                let excess = raw.multibyte_excess();
                if excess > 0 && declared + excess == actual {
                    msg.push_str(&format!(
                        "; the {excess}-byte gap equals the extra bytes of non-ASCII characters, so the sender is counting characters, not bytes"
                    ));
                }
                w.issue(Severity::Error, "BodyLength", Some(i), msg);
            }
            _ => {}
        }
    }
    // CheckSum.
    if let (Some(i), Some(actual)) = (f.iter().rposition(|x| x.tag == Some(10)), raw.computed_checksum()) {
        let v = &f[i].value;
        if v.len() != 3 || !all_digits(v) {
            w.issue(Severity::Error, "CheckSum", Some(i), format!("CheckSum(10)='{v}' must be exactly 3 digits (expected {actual:03})"));
        } else if v.parse::<u32>().ok() != Some(actual as u32) {
            w.issue(Severity::Error, "CheckSum", Some(i), format!("CheckSum(10)={v} but the bytes sum to {actual:03}"));
        }
    }

    // Message type.
    let msgtype = raw.get(35).map(str::to_string);
    let mdef = msgtype.as_deref().and_then(|t| dict.messages.get(t));
    if let (Some(t), None) = (&msgtype, mdef) {
        w.issue(Severity::Error, "UnknownMsgType", raw.find(35), format!("MsgType(35)={t} is not defined in the dictionary"));
    }

    // Structure + groups.
    let (nodes, seen) = w.walk_top(mdef);

    // Required fields at top level.
    let mut layouts: Vec<(&Layout, &str)> = vec![(&dict.header, "header"), (&dict.trailer, "trailer")];
    if let Some(m) = mdef {
        layouts.push((&m.layout, m.name.as_str()));
    }
    for (layout, owner) in layouts {
        for e in &layout.entries {
            if e.required() && !seen.contains_key(&e.tag()) {
                w.issue(Severity::Error, "MissingRequired", None, format!("{} is required in {owner} but missing", dict.label(e.tag())));
            }
        }
    }

    // Conditional rules.
    if let Some(m) = mdef {
        for r in &m.rules {
            let Some(&wi) = seen.get(&r.when) else { continue };
            let v = &f[wi].value;
            if !r.values.is_empty() && !r.values.iter().any(|x| x == v) {
                continue;
            }
            let cond = match dict.enum_desc(r.when, v) {
                Some(d) => format!("{}={v} ({d})", dict.label(r.when)),
                None => format!("{}={v}", dict.label(r.when)),
            };
            for t in &r.require {
                if !seen.contains_key(t) {
                    let msg = format!("{} is required when {cond}", dict.label(*t));
                    w.issue(r.severity, "ConditionallyRequired", Some(wi), msg);
                }
            }
            for t in &r.forbid {
                if let Some(&fi) = seen.get(t) {
                    let msg = format!("{} must not be sent when {cond}", dict.label(*t));
                    w.issue(r.severity, "ConditionallyForbidden", Some(fi), msg);
                }
            }
        }
    }

    // Types and enums.
    for (idx, field) in f.iter().enumerate() {
        let Some(tag) = field.tag else { continue };
        if tag == 10 {
            continue; // checked above
        }
        if let Some(def) = dict.field(tag) {
            if let Some(e) = check_value(&def.ftype, &def.enums, &field.value) {
                w.issue(Severity::Error, "BadValue", Some(idx), format!("{}: {e}", dict.label(tag)));
            }
        }
    }

    let mut issues = w.issues;
    issues.sort_by_key(|i| (i.field.unwrap_or(usize::MAX), i.severity as u8));
    Validated { msgtype, nodes, issues }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{encode, split_messages};

    fn d44() -> Dictionary {
        Dictionary::builtin("FIX.4.4").unwrap()
    }
    fn hdr() -> Vec<(u32, String)> {
        vec![
            (35, "D".into()),
            (49, "BUY".into()),
            (56, "SELL".into()),
            (34, "2".into()),
            (52, "20261218-09:30:00.000".into()),
        ]
    }
    fn codes(v: &Validated) -> Vec<&'static str> {
        v.issues.iter().map(|i| i.code).collect()
    }

    #[test]
    fn clean_order_with_nested_groups() {
        let mut f = hdr();
        f.extend([
            (11, "C1".into()),
            (453, "2".into()),
            (448, "TRDR1".into()),
            (447, "D".into()),
            (452, "11".into()),
            (802, "1".into()),
            (523, "DESK7".into()),
            (803, "4".into()),
            (448, "FIRM".into()),
            (452, "1".into()),
            (55, "ACME".into()),
            (54, "1".into()),
            (60, "20261218-09:30:00.000".into()),
            (38, "100".into()),
            (40, "2".into()),
            (44, "10.5".into()),
        ]);
        let raw = &split_messages(&encode("FIX.4.4", &f, b'|'))[0];
        let v = validate(&d44(), raw);
        assert!(v.issues.is_empty(), "{:?}", v.issues);
    }

    #[test]
    fn catches_group_count_conditional_and_checksum() {
        let mut f = hdr();
        f.extend([
            (11, "C1".into()),
            (453, "2".into()),
            (448, "TRDR1".into()),
            (452, "11".into()),
            (55, "ACME".into()),
            (54, "1".into()),
            (60, "20261218-09:30:00.000".into()),
            (38, "100".into()),
            (40, "2".into()),
        ]);
        let mut text = encode("FIX.4.4", &f, b'|');
        text = text.replace("10=", "10=9"); // break checksum format
        let raw = &split_messages(&text)[0];
        let v = validate(&d44(), raw);
        let c = codes(&v);
        assert!(c.contains(&"GroupCount"), "{c:?}");
        assert!(c.contains(&"ConditionallyRequired"), "{c:?}");
        assert!(c.contains(&"CheckSum"), "{c:?}");
    }

    #[test]
    fn body_length_character_counting_hint() {
        let mut f = hdr();
        f[0] = (35, "0".into());
        f.push((112, "café".into()));
        let good = encode("FIX.4.4", &f, b'|');
        let raw0 = &split_messages(&good)[0];
        let n = raw0.computed_body_length().unwrap();
        let bad = good.replacen(&format!("9={n}|"), &format!("9={}|", n - 1), 1);
        let v = validate(&d44(), &split_messages(&bad)[0]);
        let t = &v.issues.iter().find(|i| i.code == "BodyLength").unwrap().text;
        assert!(t.contains("counting characters"), "{t}");
    }
}
