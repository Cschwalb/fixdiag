//! A deliberately small XML reader for the dictionary subset.
//!
//! Supports elements, attributes ('...' or "..."), self-closing tags,
//! comments, the `<?xml ?>` prolog and `<!DOCTYPE>`. Text content is ignored.
//! Every element remembers its source line so dictionary errors can point at it.

#[derive(Debug, Clone)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    pub line: usize,
}

impl Element {
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct XmlError {
    pub line: usize,
    pub msg: String,
}

impl std::fmt::Display for XmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

struct Reader<'a> {
    s: &'a [u8],
    pos: usize,
    newlines: Vec<usize>,
}

impl<'a> Reader<'a> {
    fn line(&self, pos: usize) -> usize {
        match self.newlines.binary_search(&pos) {
            Ok(i) | Err(i) => i + 1,
        }
    }
    fn err<T>(&self, msg: impl Into<String>) -> Result<T, XmlError> {
        Err(XmlError { line: self.line(self.pos), msg: msg.into() })
    }
    fn starts(&self, p: &str) -> bool {
        self.s[self.pos..].starts_with(p.as_bytes())
    }
    fn skip_ws(&mut self) {
        while self.pos < self.s.len() && self.s[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn skip_past(&mut self, end: &str) -> Result<(), XmlError> {
        let start = self.pos;
        while self.pos < self.s.len() {
            if self.starts(end) {
                self.pos += end.len();
                return Ok(());
            }
            self.pos += 1;
        }
        self.pos = start;
        self.err(format!("unterminated construct, expected '{end}'"))
    }
    fn name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        while self.pos < self.s.len() {
            let c = self.s[self.pos];
            if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return self.err("expected a name");
        }
        Ok(String::from_utf8_lossy(&self.s[start..self.pos]).into_owned())
    }
}

fn unescape(v: &str) -> String {
    v.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Parse a document and return its root element.
pub fn parse(src: &str) -> Result<Element, XmlError> {
    let s = src.as_bytes();
    let newlines = s.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i).collect();
    let mut r = Reader { s, pos: 0, newlines };
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;

    while r.pos < s.len() {
        if s[r.pos] != b'<' {
            if !s[r.pos].is_ascii_whitespace() && stack.is_empty() {
                return r.err("text outside the root element");
            }
            r.pos += 1;
            continue;
        }
        if r.starts("<?") {
            r.skip_past("?>")?;
        } else if r.starts("<!--") {
            r.skip_past("-->")?;
        } else if r.starts("<!") {
            r.skip_past(">")?;
        } else if r.starts("</") {
            r.pos += 2;
            let name = r.name()?;
            r.skip_ws();
            if !r.starts(">") {
                return r.err(format!("expected '>' to close </{name}"));
            }
            r.pos += 1;
            let el = match stack.pop() {
                Some(el) => el,
                None => return r.err(format!("closing tag </{name}> without an opening tag")),
            };
            if el.name != name {
                return r.err(format!("</{name}> closes <{}> opened on line {}", el.name, el.line));
            }
            match stack.last_mut() {
                Some(parent) => parent.children.push(el),
                None => {
                    if root.is_some() {
                        return r.err("more than one root element");
                    }
                    root = Some(el)
                }
            }
        } else {
            let line = r.line(r.pos);
            r.pos += 1;
            let name = r.name()?;
            let mut el = Element { name, attrs: Vec::new(), children: Vec::new(), line };
            loop {
                r.skip_ws();
                if r.pos >= s.len() {
                    return r.err(format!("unterminated <{}>", el.name));
                }
                if r.starts("/>") {
                    r.pos += 2;
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(el),
                        None => {
                            if root.is_some() {
                                return r.err("more than one root element");
                            }
                            root = Some(el)
                        }
                    }
                    break;
                }
                if r.starts(">") {
                    r.pos += 1;
                    stack.push(el);
                    break;
                }
                let key = r.name()?;
                r.skip_ws();
                if !r.starts("=") {
                    return r.err(format!("attribute '{key}' has no value"));
                }
                r.pos += 1;
                r.skip_ws();
                let q = match s.get(r.pos) {
                    Some(b'"') => b'"',
                    Some(b'\'') => b'\'',
                    _ => return r.err(format!("attribute '{key}' value must be quoted")),
                };
                r.pos += 1;
                let start = r.pos;
                while r.pos < s.len() && s[r.pos] != q {
                    r.pos += 1;
                }
                if r.pos >= s.len() {
                    return r.err(format!("unterminated value for attribute '{key}'"));
                }
                let raw = String::from_utf8_lossy(&s[start..r.pos]).into_owned();
                r.pos += 1;
                if el.attrs.iter().any(|(k, _)| *k == key) {
                    return r.err(format!("duplicate attribute '{key}'"));
                }
                el.attrs.push((key, unescape(&raw)));
            }
        }
    }
    if let Some(open) = stack.last() {
        return Err(XmlError { line: open.line, msg: format!("<{}> is never closed", open.name) });
    }
    root.ok_or(XmlError { line: 1, msg: "document has no root element".into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_and_self_closing() {
        let doc = r#"<?xml version="1.0"?>
<!-- c -->
<fix major="4" minor='4'>
  <fields><field number="11" name="ClOrdID" type="STRING"/></fields>
</fix>"#;
        let root = parse(doc).unwrap();
        assert_eq!(root.name, "fix");
        assert_eq!(root.attr("minor"), Some("4"));
        let f = &root.child("fields").unwrap().children[0];
        assert_eq!(f.attr("name"), Some("ClOrdID"));
        assert_eq!(f.line, 4);
    }

    #[test]
    fn reports_mismatched_close() {
        let e = parse("<a>\n<b></a>").unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.msg.contains("closes <b>"));
    }
}
