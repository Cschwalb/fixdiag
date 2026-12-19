//! Human-readable output: tag names instead of numbers, enum descriptions,
//! indented repeating groups, and malformed fields highlighted.

use crate::dict::{Dictionary, Severity};
use crate::msg::RawMessage;
use crate::validate::{Node, Validated};

#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("31;1", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("36", s)
    }
    /// Reverse-video highlight for spans inside the raw wire text.
    pub fn hl(&self, s: &str, sev: Severity) -> String {
        if self.color {
            let code = if sev == Severity::Error { "41;97" } else { "43;30" };
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            format!("[[{s}]]")
        }
    }
    pub fn sev(&self, s: Severity) -> String {
        match s {
            Severity::Error => self.red("ERROR"),
            Severity::Warning => self.yellow("WARN "),
            Severity::Info => self.cyan("INFO "),
        }
    }
}

fn value_display(dict: &Dictionary, tag: Option<u32>, value: &str) -> String {
    match tag.and_then(|t| dict.enum_desc(t, value)) {
        Some(d) => format!("{value} ({d})"),
        None => value.to_string(),
    }
}

fn render_nodes(dict: &Dictionary, raw: &RawMessage, v: &Validated, nodes: &[Node], depth: usize, st: Style, out: &mut String) {
    for n in nodes {
        match n {
            Node::Field(i) => field_line(dict, raw, v, *i, depth, st, out),
            Node::Group { field, instances } => {
                field_line(dict, raw, v, *field, depth, st, out);
                for (k, inst) in instances.iter().enumerate() {
                    out.push_str(&format!("{:>6}  {}{}\n", "", "  ".repeat(depth + 1), st.dim(&format!("-- instance {} --", k + 1))));
                    render_nodes(dict, raw, v, inst, depth + 2, st, out);
                }
            }
        }
    }
}

fn field_line(dict: &Dictionary, raw: &RawMessage, v: &Validated, i: usize, depth: usize, st: Style, out: &mut String) {
    let f = &raw.fields[i];
    let name = match f.tag {
        Some(t) => dict.name(t),
        None => "?".into(),
    };
    let tag = f.tag_text.clone();
    let issues: Vec<_> = v.issues_for(i).collect();
    let worst = issues.iter().map(|x| x.severity).min_by_key(|s| *s as u8);
    let indent = "  ".repeat(depth);
    let name_col = format!("{indent}{name:<width$}", width = 22usize.saturating_sub(indent.len()).max(8));
    let val = value_display(dict, f.tag, &f.value);
    let (name_col, val) = match worst {
        Some(Severity::Error) => (st.red(&name_col), st.red(&val)),
        Some(Severity::Warning) => (st.yellow(&name_col), st.yellow(&val)),
        _ => (name_col, val),
    };
    let mark = match worst {
        Some(Severity::Error) => st.red("x"),
        Some(Severity::Warning) => st.yellow("!"),
        _ => " ".into(),
    };
    out.push_str(&format!("{mark}{tag:>5}  {name_col} {val}\n"));
    for x in issues {
        out.push_str(&format!("{:>8}{indent}{} {}\n", "", st.sev(x.severity), x.text));
    }
}

/// Raw wire text with offending fields highlighted (SOH shown as '|').
pub fn highlight_wire(raw: &RawMessage, v: &Validated, st: Style) -> String {
    let mut sev_of: Vec<Option<Severity>> = vec![None; raw.fields.len()];
    for x in &v.issues {
        if let Some(i) = x.field {
            let cur = sev_of[i];
            if cur.is_none_or(|c| (x.severity as u8) < (c as u8)) {
                sev_of[i] = Some(x.severity);
            }
        }
    }
    let mut out = String::new();
    let mut pos = 0;
    let text = &raw.text;
    for (i, f) in raw.fields.iter().enumerate() {
        out.push_str(&text[pos..f.start].replace(raw.delim as char, "|"));
        let seg = &text[f.start..f.end];
        match sev_of[i] {
            Some(s) if s != Severity::Info => out.push_str(&st.hl(seg, s)),
            _ => out.push_str(seg),
        }
        pos = f.end;
    }
    out.push_str(&text[pos..].replace(raw.delim as char, "|"));
    out
}

pub fn render_message(dict: &Dictionary, raw: &RawMessage, v: &Validated, st: Style) -> String {
    let mut out = String::new();
    let mt = v.msgtype.clone().unwrap_or_else(|| "?".into());
    let (e, w) = (v.count(Severity::Error), v.count(Severity::Warning));
    let verdict = if e > 0 {
        st.red(&format!("{e} error(s), {w} warning(s)"))
    } else if w > 0 {
        st.yellow(&format!("{w} warning(s)"))
    } else {
        st.green("valid")
    };
    let seq = raw.get(34).map(|s| format!("  MsgSeqNum {s}")).unwrap_or_default();
    out.push_str(&format!(
        "{} {}  {}{seq}  {verdict}\n",
        st.bold(&format!("line {}:", raw.line)),
        st.bold(&dict.msg_name(&mt)),
        st.dim(&format!("MsgType={mt}"))
    ));
    if !raw.prefix.is_empty() {
        out.push_str(&format!("  {}\n", st.dim(&raw.prefix)));
    }
    out.push_str(&format!("  {}\n", highlight_wire(raw, v, st)));
    render_nodes(dict, raw, v, &v.nodes, 0, st, &mut out);
    for x in v.issues.iter().filter(|x| x.field.is_none()) {
        out.push_str(&format!("{:>8}{} {}\n", "", st.sev(x.severity), x.text));
    }
    out
}
