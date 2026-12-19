//! Dictionary compiler: QuickFIX-style XML subset -> resolved, tag-indexed layouts.
//!
//! Supported elements (a strict subset of the QuickFIX data dictionary format):
//!   <fix major minor>  <header> <trailer> <messages> <components> <fields>
//!   <message name msgtype msgcat>   <field name required>
//!   <group name required>           <component name required>
//!   <field number name type> with <value enum description/> children
//! One extension for conditionally required fields, allowed inside <message>:
//!   <rule when="OrdType" in="2,4" require="Price" />
//!   <rule when="OrdType" in="1" forbid="Price" severity="warning" />
//!   <rule when="ExecType" in="F" require="LastQty,LastPx" />
//! `when` may also be used without `in`, meaning "whenever the field is present".

use crate::xml::{self, Element};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldType {
    Int,
    Length,
    NumInGroup,
    SeqNum,
    TagNum,
    DayOfMonth,
    Float,
    Qty,
    Price,
    PriceOffset,
    Amt,
    Percentage,
    Char,
    Boolean,
    Str,
    MultipleValueString,
    Currency,
    Exchange,
    UtcTimestamp,
    UtcTimeOnly,
    UtcDateOnly,
    LocalMktDate,
    MonthYear,
    Data,
    Other(String),
}

impl FieldType {
    pub fn parse_type(s: &str) -> FieldType {
        match s.to_ascii_uppercase().as_str() {
            "INT" => FieldType::Int,
            "LENGTH" => FieldType::Length,
            "NUMINGROUP" => FieldType::NumInGroup,
            "SEQNUM" => FieldType::SeqNum,
            "TAGNUM" => FieldType::TagNum,
            "DAYOFMONTH" => FieldType::DayOfMonth,
            "FLOAT" => FieldType::Float,
            "QTY" | "QUANTITY" => FieldType::Qty,
            "PRICE" => FieldType::Price,
            "PRICEOFFSET" => FieldType::PriceOffset,
            "AMT" => FieldType::Amt,
            "PERCENTAGE" => FieldType::Percentage,
            "CHAR" => FieldType::Char,
            "BOOLEAN" => FieldType::Boolean,
            "STRING" | "COUNTRY" => FieldType::Str,
            "MULTIPLEVALUESTRING" | "MULTIPLESTRINGVALUE" | "MULTIPLECHARVALUE" => FieldType::MultipleValueString,
            "CURRENCY" => FieldType::Currency,
            "EXCHANGE" => FieldType::Exchange,
            "UTCTIMESTAMP" | "TIME" => FieldType::UtcTimestamp,
            "UTCTIMEONLY" => FieldType::UtcTimeOnly,
            "UTCDATEONLY" | "UTCDATE" | "DATE" => FieldType::UtcDateOnly,
            "LOCALMKTDATE" => FieldType::LocalMktDate,
            "MONTHYEAR" => FieldType::MonthYear,
            "DATA" => FieldType::Data,
            other => FieldType::Other(other.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub tag: u32,
    pub name: String,
    pub ftype: FieldType,
    /// (wire value, description)
    pub enums: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub enum Entry {
    Field { tag: u32, required: bool },
    Group(GroupDef),
}

impl Entry {
    pub fn tag(&self) -> u32 {
        match self {
            Entry::Field { tag, .. } => *tag,
            Entry::Group(g) => g.count_tag,
        }
    }
    pub fn required(&self) -> bool {
        match self {
            Entry::Field { required, .. } => *required,
            Entry::Group(g) => g.required,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GroupDef {
    pub count_tag: u32,
    pub required: bool,
    pub layout: Layout,
}

impl GroupDef {
    /// The delimiter: the first field of every group instance.
    pub fn delim(&self) -> u32 {
        self.layout.entries[0].tag()
    }
}

/// An ordered list of fields/groups at one nesting level, plus a tag index.
#[derive(Debug, Clone, Default)]
pub struct Layout {
    pub entries: Vec<Entry>,
    pub index: HashMap<u32, usize>,
}

impl Layout {
    pub fn get(&self, tag: u32) -> Option<&Entry> {
        self.index.get(&tag).map(|i| &self.entries[*i])
    }
    pub fn contains(&self, tag: u32) -> bool {
        self.index.contains_key(&tag)
    }
    fn push(&mut self, e: Entry) -> Result<(), u32> {
        let tag = e.tag();
        if self.index.contains_key(&tag) {
            return Err(tag);
        }
        self.index.insert(tag, self.entries.len());
        self.entries.push(e);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub when: u32,
    /// Empty = "whenever `when` is present".
    pub values: Vec<String>,
    pub require: Vec<u32>,
    pub forbid: Vec<u32>,
    pub severity: Severity,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct MessageDef {
    pub name: String,
    pub msgtype: String,
    pub category: String,
    pub layout: Layout,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
pub struct Dictionary {
    pub begin_string: String,
    pub fields: HashMap<u32, FieldDef>,
    pub by_name: HashMap<String, u32>,
    pub header: Layout,
    pub trailer: Layout,
    pub messages: HashMap<String, MessageDef>,
}

#[derive(Debug, Clone)]
pub struct DictError {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for DictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

pub const BUILTIN_FIX42: &str = include_str!("../dict/FIX42.xml");
pub const BUILTIN_FIX44: &str = include_str!("../dict/FIX44.xml");

struct Compiler<'a> {
    fields: HashMap<u32, FieldDef>,
    by_name: HashMap<String, u32>,
    components: HashMap<String, &'a Element>,
    errors: Vec<DictError>,
}

impl<'a> Compiler<'a> {
    fn err(&mut self, line: usize, msg: impl Into<String>) {
        self.errors.push(DictError { line, msg: msg.into() });
    }

    fn resolve(&mut self, el: &Element) -> Option<u32> {
        let name = match el.attr("name") {
            Some(n) => n,
            None => {
                self.err(el.line, format!("<{}> without a name attribute", el.name));
                return None;
            }
        };
        match self.by_name.get(name) {
            Some(t) => Some(*t),
            None => {
                self.err(el.line, format!("'{name}' is not defined in <fields>"));
                None
            }
        }
    }

    fn required(&mut self, el: &Element) -> bool {
        match el.attr("required") {
            Some("Y") | Some("y") => true,
            Some("N") | Some("n") | None => false,
            Some(other) => {
                self.err(el.line, format!("required must be Y or N, found '{other}'"));
                false
            }
        }
    }

    /// Build a layout from child elements. `optional_ctx` forces inner fields
    /// optional (fields of an optional component are only required when the
    /// component is used; we take the lenient reading).
    fn layout(&mut self, children: &[Element], stack: &mut Vec<String>, optional_ctx: bool, into: &mut Layout) {
        for el in children {
            match el.name.as_str() {
                "field" => {
                    let req = self.required(el) && !optional_ctx;
                    if let Some(tag) = self.resolve(el) {
                        if into.push(Entry::Field { tag, required: req }).is_err() {
                            self.err(el.line, format!("{} appears twice at the same level", self.fields[&tag].name));
                        }
                    }
                }
                "group" => {
                    let req = self.required(el) && !optional_ctx;
                    let tag = self.resolve(el);
                    let mut inner = Layout::default();
                    self.layout(&el.children, stack, false, &mut inner);
                    if let Some(tag) = tag {
                        if self.fields[&tag].ftype != FieldType::NumInGroup {
                            self.err(el.line, format!("group counter {} should have type NUMINGROUP", self.fields[&tag].name));
                        }
                        if inner.entries.is_empty() {
                            self.err(el.line, format!("group {} has no member fields", self.fields[&tag].name));
                            continue;
                        }
                        if let Entry::Group(_) = inner.entries[0] {
                            self.err(el.line, "the first member of a group must be a plain field (the delimiter)");
                        }
                        let g = GroupDef { count_tag: tag, required: req, layout: inner };
                        if into.push(Entry::Group(g)).is_err() {
                            self.err(el.line, format!("{} appears twice at the same level", self.fields[&tag].name));
                        }
                    }
                }
                "component" => {
                    let req = self.required(el);
                    let name = el.attr("name").unwrap_or("").to_string();
                    if stack.contains(&name) {
                        self.err(el.line, format!("component cycle: {} -> {name}", stack.join(" -> ")));
                        continue;
                    }
                    let comp = match self.components.get(&name) {
                        Some(c) => *c,
                        None => {
                            self.err(el.line, format!("component '{name}' is not defined"));
                            continue;
                        }
                    };
                    stack.push(name);
                    self.layout(&comp.children, stack, optional_ctx || !req, into);
                    stack.pop();
                }
                "rule" => {} // handled by the message compiler
                other => self.err(el.line, format!("unexpected <{other}> in a field list")),
            }
        }
    }

    fn names_to_tags(&mut self, line: usize, list: Option<&str>) -> Vec<u32> {
        let mut out = Vec::new();
        for n in list.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match self.by_name.get(n) {
                Some(t) => out.push(*t),
                None => self.err(line, format!("rule refers to unknown field '{n}'")),
            }
        }
        out
    }

    fn rule(&mut self, el: &Element, layout: &Layout, header: &Layout) -> Option<Rule> {
        let when = self.names_to_tags(el.line, el.attr("when"));
        if when.len() != 1 {
            self.err(el.line, "rule needs exactly one field in when=\"...\"");
            return None;
        }
        let require = self.names_to_tags(el.line, el.attr("require"));
        let forbid = self.names_to_tags(el.line, el.attr("forbid"));
        if require.is_empty() && forbid.is_empty() {
            self.err(el.line, "rule needs require=\"...\" or forbid=\"...\"");
        }
        for t in require.iter().chain(forbid.iter()).chain(when.iter()) {
            if !layout.contains(*t) && !header.contains(*t) {
                self.err(el.line, format!("rule field {} is not a top-level field of this message", self.fields[t].name));
            }
        }
        let severity = match el.attr("severity") {
            None | Some("error") => Severity::Error,
            Some("warning") => Severity::Warning,
            Some("info") => Severity::Info,
            Some(o) => {
                self.err(el.line, format!("unknown severity '{o}'"));
                Severity::Error
            }
        };
        let values: Vec<String> = el
            .attr("in")
            .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        // Check rule values against the enum, if any.
        if let Some(fd) = self.fields.get(&when[0]) {
            if !fd.enums.is_empty() {
                let bad: Vec<&String> = values.iter().filter(|v| !fd.enums.iter().any(|(e, _)| e == *v)).collect();
                if !bad.is_empty() {
                    let msg = format!("rule values {bad:?} are not valid {} enums", fd.name);
                    self.err(el.line, msg);
                }
            }
        }
        Some(Rule { when: when[0], values, require, forbid, severity, line: el.line })
    }
}

impl Dictionary {
    pub fn builtin(begin_string: &str) -> Option<Dictionary> {
        let src = match begin_string {
            "FIX.4.2" => BUILTIN_FIX42,
            "FIX.4.4" => BUILTIN_FIX44,
            _ => return None,
        };
        Some(Dictionary::compile(src).expect("built-in dictionary compiles"))
    }

    pub fn compile(src: &str) -> Result<Dictionary, Vec<DictError>> {
        let root = xml::parse(src).map_err(|e| vec![DictError { line: e.line, msg: e.msg }])?;
        let mut c = Compiler { fields: HashMap::new(), by_name: HashMap::new(), components: HashMap::new(), errors: Vec::new() };
        if root.name != "fix" {
            c.err(root.line, format!("root element must be <fix>, found <{}>", root.name));
            return Err(c.errors);
        }
        let begin_string = match (root.attr("major"), root.attr("minor")) {
            (Some(ma), Some(mi)) => format!("FIX.{ma}.{mi}"),
            _ => {
                c.err(root.line, "<fix> needs major and minor attributes");
                String::new()
            }
        };

        // 1. Fields.
        match root.child("fields") {
            None => c.err(root.line, "missing <fields> section"),
            Some(fs) => {
                for f in &fs.children {
                    if f.name != "field" {
                        c.err(f.line, format!("unexpected <{}> in <fields>", f.name));
                        continue;
                    }
                    let (num, name, ty) = (f.attr("number"), f.attr("name"), f.attr("type"));
                    let (Some(num), Some(name), Some(ty)) = (num, name, ty) else {
                        c.err(f.line, "field definition needs number, name and type");
                        continue;
                    };
                    let tag: u32 = match num.parse() {
                        Ok(t) if t > 0 => t,
                        _ => {
                            c.err(f.line, format!("field number '{num}' is not a positive integer"));
                            continue;
                        }
                    };
                    if let Some(prev) = c.fields.get(&tag) {
                        let msg = format!("tag {tag} defined twice ({} and {name})", prev.name);
                        c.err(f.line, msg);
                        continue;
                    }
                    if c.by_name.contains_key(name) {
                        c.err(f.line, format!("field name {name} defined twice"));
                        continue;
                    }
                    let mut enums = Vec::new();
                    for v in &f.children {
                        match (v.name.as_str(), v.attr("enum")) {
                            ("value", Some(e)) => enums.push((e.to_string(), v.attr("description").unwrap_or("").to_string())),
                            _ => c.err(v.line, "expected <value enum=\"..\" description=\"..\"/>"),
                        }
                    }
                    c.by_name.insert(name.to_string(), tag);
                    c.fields.insert(tag, FieldDef { tag, name: name.to_string(), ftype: FieldType::parse_type(ty), enums });
                }
            }
        }

        // 2. Components (resolved lazily, with cycle detection).
        if let Some(cs) = root.child("components") {
            for comp in &cs.children {
                match comp.attr("name") {
                    Some(n) if comp.name == "component" => {
                        if c.components.insert(n.to_string(), comp).is_some() {
                            c.err(comp.line, format!("component {n} defined twice"));
                        }
                    }
                    _ => c.err(comp.line, "expected <component name=\"..\">"),
                }
            }
        }

        let mut stack = Vec::new();
        let mut header = Layout::default();
        let mut trailer = Layout::default();
        match root.child("header") {
            Some(h) => c.layout(&h.children, &mut stack, false, &mut header),
            None => c.err(root.line, "missing <header> section"),
        }
        match root.child("trailer") {
            Some(t) => c.layout(&t.children, &mut stack, false, &mut trailer),
            None => c.err(root.line, "missing <trailer> section"),
        }
        for (tag, what) in [(8, "BeginString"), (9, "BodyLength"), (35, "MsgType")] {
            if !header.contains(tag) {
                c.err(root.line, format!("header must contain {what} ({tag})"));
            }
        }
        if !trailer.contains(10) {
            c.err(root.line, "trailer must contain CheckSum (10)");
        }

        // 3. Messages.
        let mut messages = HashMap::new();
        let mut names = HashSet::new();
        match root.child("messages") {
            None => c.err(root.line, "missing <messages> section"),
            Some(ms) => {
                for m in &ms.children {
                    let (Some(name), Some(mt)) = (m.attr("name"), m.attr("msgtype")) else {
                        c.err(m.line, "message needs name and msgtype");
                        continue;
                    };
                    let mut layout = Layout::default();
                    c.layout(&m.children, &mut stack, false, &mut layout);
                    for e in &layout.entries {
                        if header.contains(e.tag()) || trailer.contains(e.tag()) {
                            let msg = format!("{name}: {} is already a header/trailer field", c.fields[&e.tag()].name);
                            c.err(m.line, msg);
                        }
                    }
                    let mut rules = Vec::new();
                    for r in m.children.iter().filter(|e| e.name == "rule") {
                        if let Some(rule) = c.rule(r, &layout, &header) {
                            rules.push(rule);
                        }
                    }
                    if !names.insert(name.to_string()) {
                        c.err(m.line, format!("message {name} defined twice"));
                    }
                    let def = MessageDef {
                        name: name.to_string(),
                        msgtype: mt.to_string(),
                        category: m.attr("msgcat").unwrap_or("app").to_string(),
                        layout,
                        rules,
                    };
                    if messages.insert(mt.to_string(), def).is_some() {
                        c.err(m.line, format!("msgtype {mt} defined twice"));
                    }
                }
            }
        }

        if !c.errors.is_empty() {
            c.errors.sort_by_key(|e| e.line);
            return Err(c.errors);
        }
        Ok(Dictionary { begin_string, fields: c.fields, by_name: c.by_name, header, trailer, messages })
    }

    pub fn field(&self, tag: u32) -> Option<&FieldDef> {
        self.fields.get(&tag)
    }

    /// Field name, or "Tag<n>" when the tag is not in the dictionary.
    pub fn name(&self, tag: u32) -> String {
        self.fields.get(&tag).map(|f| f.name.clone()).unwrap_or_else(|| format!("Tag{tag}"))
    }

    /// "CumQty(14)" — used in diagnostics so readers get both.
    pub fn label(&self, tag: u32) -> String {
        format!("{}({tag})", self.name(tag))
    }

    pub fn tag(&self, name: &str) -> Option<u32> {
        self.by_name.get(name).copied()
    }

    pub fn enum_desc(&self, tag: u32, value: &str) -> Option<&str> {
        self.fields.get(&tag)?.enums.iter().find(|(v, _)| v == value).map(|(_, d)| d.as_str())
    }

    pub fn msg_name(&self, msgtype: &str) -> String {
        self.messages.get(msgtype).map(|m| m.name.clone()).unwrap_or_else(|| format!("MsgType {msgtype}"))
    }

    pub fn stats(&self) -> String {
        fn count_groups(l: &Layout) -> usize {
            l.entries.iter().map(|e| if let Entry::Group(g) = e { 1 + count_groups(&g.layout) } else { 0 }).sum()
        }
        let groups: usize = self.messages.values().map(|m| count_groups(&m.layout)).sum();
        let rules: usize = self.messages.values().map(|m| m.rules.len()).sum();
        format!(
            "{}: {} fields, {} messages, {} repeating groups (incl. nested), {} conditional rules",
            self.begin_string,
            self.fields.len(),
            self.messages.len(),
            groups,
            rules
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_compile() {
        let d42 = Dictionary::compile(BUILTIN_FIX42).unwrap_or_else(|e| panic!("{e:?}"));
        let d44 = Dictionary::compile(BUILTIN_FIX44).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(d42.begin_string, "FIX.4.2");
        assert_eq!(d44.begin_string, "FIX.4.4");
        assert_eq!(d44.name(11), "ClOrdID");
        let nos = &d44.messages["D"];
        assert!(nos.layout.contains(55), "Instrument component flattened");
        match nos.layout.get(453) {
            Some(Entry::Group(g)) => assert_eq!(g.delim(), 448),
            _ => panic!("NoPartyIDs group"),
        }
    }

    #[test]
    fn reports_errors_with_lines() {
        let src = r#"<fix major="4" minor="4">
<header><field name="BeginString" required="Y"/><field name="BodyLength" required="Y"/><field name="MsgType" required="Y"/></header>
<trailer><field name="CheckSum" required="Y"/></trailer>
<messages>
  <message name="X" msgtype="X"><field name="Nope" required="Y"/><component name="Loop"/></message>
</messages>
<components><component name="Loop"><component name="Loop"/></component></components>
<fields>
  <field number="8" name="BeginString" type="STRING"/><field number="9" name="BodyLength" type="LENGTH"/>
  <field number="35" name="MsgType" type="STRING"/><field number="10" name="CheckSum" type="STRING"/>
</fields></fix>"#;
        let errs = Dictionary::compile(src).unwrap_err();
        let text: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
        assert!(text.iter().any(|t| t.contains("'Nope' is not defined")), "{text:?}");
        assert!(text.iter().any(|t| t.contains("component cycle")), "{text:?}");
    }
}
