//! Wire-level parsing: find FIX messages in log lines and split them into fields
//! while keeping byte offsets (for highlighting) and computing BodyLength/CheckSum.

pub const SOH: u8 = 0x01;

#[derive(Debug, Clone)]
pub struct RawField {
    /// None when the tag is not a positive integer.
    pub tag: Option<u32>,
    pub tag_text: String,
    pub value: String,
    /// Byte span of `tag=value` inside `RawMessage::text`.
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct RawMessage {
    /// 1-based line in the input.
    pub line: usize,
    /// Anything before `8=FIX` on that line (timestamps, direction markers...).
    pub prefix: String,
    pub text: String,
    pub delim: u8,
    pub fields: Vec<RawField>,
    /// Token-level problems: (field index if known, description).
    pub problems: Vec<(Option<usize>, String)>,
    /// No CheckSum(10) was found: the log cut this message off.
    pub truncated: bool,
}

impl RawMessage {
    pub fn find(&self, tag: u32) -> Option<usize> {
        self.fields.iter().position(|f| f.tag == Some(tag))
    }
    pub fn get(&self, tag: u32) -> Option<&str> {
        self.find(tag).map(|i| self.fields[i].value.as_str())
    }

    /// Bytes counted by BodyLength: after the `9=` field's delimiter up to and
    /// including the delimiter before `10=`. None if 9 or 10 is missing.
    pub fn computed_body_length(&self) -> Option<usize> {
        let nine = self.find(9)?;
        let ten = self.fields.iter().rposition(|f| f.tag == Some(10))?;
        let body_start = self.fields[nine].end + 1;
        let cs_start = self.fields[ten].start;
        if cs_start < body_start {
            return None;
        }
        Some(cs_start - body_start)
    }

    /// Sum of all bytes before `10=` (delimiters counted as SOH), mod 256.
    pub fn computed_checksum(&self) -> Option<u8> {
        let ten = self.fields.iter().rposition(|f| f.tag == Some(10))?;
        let upto = self.fields[ten].start;
        let sum: u32 = self.text.as_bytes()[..upto]
            .iter()
            .map(|b| if *b == self.delim { SOH as u32 } else { *b as u32 })
            .sum();
        Some((sum % 256) as u8)
    }

    /// Number of non-ASCII bytes beyond one per character (a classic BodyLength bug).
    pub fn multibyte_excess(&self) -> usize {
        self.text.len() - self.text.chars().count()
    }

    /// The message with SOH shown as '|', for display.
    pub fn display_text(&self) -> String {
        self.text.replace(SOH as char, "|")
    }
}

fn split_fields(text: &str, delim: u8) -> (Vec<RawField>, Vec<(Option<usize>, String)>) {
    let mut fields = Vec::new();
    let mut problems = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let end = bytes[start..].iter().position(|b| *b == delim).map(|p| start + p).unwrap_or(bytes.len());
        let tok = &text[start..end];
        if !tok.is_empty() {
            let idx = fields.len();
            match tok.find('=') {
                None => {
                    problems.push((Some(idx), format!("'{tok}' has no '=' (tag=value expected)")));
                    fields.push(RawField { tag: None, tag_text: tok.to_string(), value: String::new(), start, end });
                }
                Some(eq) => {
                    let tag_text = &tok[..eq];
                    let tag = tag_text.parse::<u32>().ok().filter(|t| *t > 0 && !tag_text.starts_with('0'));
                    if tag.is_none() {
                        problems.push((Some(idx), format!("tag '{tag_text}' is not a positive integer")));
                    }
                    fields.push(RawField { tag, tag_text: tag_text.to_string(), value: tok[eq + 1..].to_string(), start, end });
                }
            }
        } else if end < bytes.len() {
            problems.push((None, format!("empty field (two delimiters in a row) at byte {start}")));
        }
        start = end + 1;
    }
    if !text.as_bytes().last().is_some_and(|b| *b == delim) {
        problems.push((fields.len().checked_sub(1), "message does not end with a field delimiter".into()));
    }
    (fields, problems)
}

/// Parse one message text (already isolated) with a known delimiter.
pub fn parse_message(text: &str, delim: u8, line: usize, prefix: &str) -> RawMessage {
    let (fields, problems) = split_fields(text, delim);
    RawMessage { line, prefix: prefix.to_string(), text: text.to_string(), delim, fields, problems, truncated: false }
}

/// What the scanner had to do to get messages out of the log.
#[derive(Debug, Clone, Default)]
pub struct Hygiene {
    pub lines: usize,
    pub blank_lines: usize,
    /// Non-empty lines with no FIX message on them (app logs, stack traces...).
    pub noise_lines: usize,
    pub messages: usize,
    /// Lines that held more than one message.
    pub multi_message_lines: usize,
    /// Messages with no CheckSum(10): cut off in the log.
    pub truncated: usize,
    /// Messages followed by non-FIX text on the same line.
    pub trailing_junk: usize,
    /// Lines whose bytes were not valid UTF-8 (shown as U+FFFD).
    pub bad_byte_lines: usize,
    /// Messages whose delimiter was written as an escape (^A, <SOH>, \x01, \u0001, \001, ␁).
    pub escaped_delims: usize,
    /// Delimiters seen, e.g. "SOH", "|".
    pub delimiters: std::collections::BTreeSet<String>,
    /// First few noise lines, for the report.
    pub noise_samples: Vec<(usize, String)>,
    /// Byte-for-byte repeats of a message already read (logged twice), ignored.
    pub repeated: usize,
    /// BeginString values seen, e.g. "FIX.4.4".
    pub versions: std::collections::BTreeSet<String>,
}

impl Hygiene {
    pub fn is_clean(&self) -> bool {
        self.noise_lines == 0 && self.truncated == 0 && self.trailing_junk == 0 && self.bad_byte_lines == 0
    }
    pub fn summary(&self) -> String {
        let mut parts = vec![format!("{} non-blank line(s), {} message(s)", self.lines, self.messages)];
        if self.noise_lines > 0 {
            parts.push(format!("{} non-FIX line(s) skipped", self.noise_lines));
        }
        if self.repeated > 0 {
            parts.push(format!("{} repeated copies ignored", self.repeated));
        }
        if self.truncated > 0 {
            parts.push(format!("{} truncated message(s)", self.truncated));
        }
        if self.trailing_junk > 0 {
            parts.push(format!("{} message(s) with trailing text cut off", self.trailing_junk));
        }
        if self.bad_byte_lines > 0 {
            parts.push(format!("{} line(s) with invalid UTF-8", self.bad_byte_lines));
        }
        if self.escaped_delims > 0 {
            parts.push(format!("{} message(s) with escaped delimiters", self.escaped_delims));
        }
        if self.multi_message_lines > 0 {
            parts.push(format!("{} line(s) holding several messages", self.multi_message_lines));
        }
        let d: Vec<&str> = self.delimiters.iter().map(|s| s.as_str()).collect();
        parts.push(format!("delimiter {}", if d.is_empty() { "-".into() } else { d.join(" + ") }));
        parts.join(", ")
    }
}

const ESCAPES: [&str; 7] = ["^A", "<SOH>", "\\x01", "\\u0001", "\\001", "\u{2401}", "<0x01>"];

fn is_tag_char(b: u8) -> bool {
    b.is_ascii_digit()
}

/// Extract every FIX message from a log, tolerating dirt: any prefix
/// (timestamps, levels, JSON wrappers), noise lines, CRLF or CR line ends,
/// several messages per line, escaped delimiters, trailing text after the
/// CheckSum, truncated messages and invalid UTF-8.
pub fn scan_log(input: &str) -> (Vec<RawMessage>, Hygiene) {
    use std::hash::{Hash, Hasher};
    let mut out = Vec::new();
    let mut h = Hygiene::default();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let sep = if !input.contains('\n') && input.contains('\r') { '\r' } else { '\n' };
    for (i, piece) in input.split(sep).enumerate() {
        let line_no = i + 1;
        let raw_line = piece.trim_end_matches('\r');
        if raw_line.trim().is_empty() {
            h.blank_lines += 1;
            continue;
        }
        h.lines += 1;
        if raw_line.contains('\u{FFFD}') {
            h.bad_byte_lines += 1;
        }
        if !raw_line.contains("8=FIX") {
            h.noise_lines += 1;
            if h.noise_samples.len() < 5 {
                h.noise_samples.push((line_no, raw_line.chars().take(120).collect()));
            }
            continue;
        }
        let mut line = raw_line.to_string();
        let mut escaped = false;
        for e in ESCAPES {
            if line.contains(e) {
                line = line.replace(e, "\x01");
                escaped = true;
            }
        }
        let b = line.as_bytes();
        let starts: Vec<usize> = (0..b.len())
            .filter(|&p| b[p..].starts_with(b"8=FIX") && (p == 0 || !b[p - 1].is_ascii_alphanumeric()))
            .collect();
        if starts.is_empty() {
            h.noise_lines += 1;
            continue;
        }
        if starts.len() > 1 {
            h.multi_message_lines += 1;
        }
        let prefix = line[..starts[0]].trim();
        for (k, &s) in starts.iter().enumerate() {
            let limit = starts.get(k + 1).copied().unwrap_or(b.len());
            // The delimiter is whatever follows the BeginString value.
            let mut p = s + 2;
            while p < limit && (b[p].is_ascii_alphanumeric() || b[p] == b'.') {
                p += 1;
            }
            let delim = match b.get(p) {
                Some(&d) if p < limit && (d == SOH || d.is_ascii_punctuation() || d == b' ' || d == b'\t') => d,
                _ => b'|',
            };
            h.delimiters.insert(if delim == SOH { "SOH".to_string() } else if delim == b'\t' { "TAB".into() } else { (delim as char).to_string() });
            // End after the CheckSum field, if there is one.
            let mut end = None;
            let mut q = p;
            while q + 3 < limit {
                if b[q] == delim && b[q + 1] == b'1' && b[q + 2] == b'0' && b[q + 3] == b'=' {
                    let mut e = q + 4;
                    while e < limit && b[e] != delim && is_tag_char(b[e]) {
                        e += 1;
                    }
                    if e < limit && b[e] == delim {
                        e += 1;
                    }
                    end = Some(e);
                }
                q += 1;
            }
            let (text, tail) = match end {
                Some(e) => (&line[s..e], &line[e..limit]),
                None => {
                    h.truncated += 1;
                    (line[s..limit].trim_end(), "")
                }
            };
            if !tail.trim().is_empty() && !tail.trim().chars().all(|c| matches!(c, '"' | '\'' | ']' | '}' | ')' | ',' | ';')) {
                h.trailing_junk += 1;
            }
            if escaped {
                h.escaped_delims += 1;
            }
            // The same message logged twice (two appenders, a retried write) is one message.
            if end.is_some() {
                let mut hs = std::collections::hash_map::DefaultHasher::new();
                text.hash(&mut hs);
                if !seen.insert(hs.finish()) {
                    h.repeated += 1;
                    continue;
                }
            }
            h.messages += 1;
            let mut m = parse_message(text, delim, line_no, if k == 0 { prefix } else { "" });
            if let Some(v) = m.get(8) {
                h.versions.insert(v.to_string());
            }
            m.truncated = end.is_none();
            if m.truncated && !text.as_bytes().ends_with(&[delim]) {
                // The last field was cut mid-value (34=1160 from 34=11605): drop it.
                if let Some(last) = m.fields.pop() {
                    m.problems.retain(|(i, _)| i.is_none_or(|i| i < m.fields.len()));
                    m.problems.push((None, format!("line cut off inside field '{}'", &m.text[last.start..last.end])));
                }
            }
            out.push(m);
        }
    }
    (out, h)
}

/// Messages only; see `scan_log` for the hygiene summary.
pub fn split_messages(input: &str) -> Vec<RawMessage> {
    scan_log(input).0
}

/// Build a correct message from (tag, value) body fields; used by the generator and tests.
/// `fields` must start with 35 and contain everything except 8, 9 and 10.
pub fn encode(begin_string: &str, fields: &[(u32, String)], delim: u8) -> String {
    let d = delim as char;
    let mut body = String::new();
    for (t, v) in fields {
        body.push_str(&format!("{t}={v}{d}"));
    }
    let mut msg = format!("8={begin_string}{d}9={}{d}{body}", body.len());
    let sum: u32 = msg.bytes().map(|b| if b == delim { 1 } else { b as u32 }).sum();
    msg.push_str(&format!("10={:03}{d}", sum % 256));
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_lengths() {
        let m = encode("FIX.4.4", &[(35, "0".into()), (49, "A".into()), (56, "B".into())], b'|');
        let raw = &split_messages(&format!("12:00:00 IN {m}"))[0];
        assert_eq!(raw.prefix, "12:00:00 IN");
        assert_eq!(raw.get(9).unwrap().parse::<usize>().unwrap(), raw.computed_body_length().unwrap());
        assert_eq!(raw.get(10).unwrap().parse::<u8>().unwrap(), raw.computed_checksum().unwrap());
    }

    #[test]
    fn soh_and_pipe_checksums_agree() {
        let f = [(35, "D".into()), (11, "X".into())];
        let a = &split_messages(&encode("FIX.4.2", &f, SOH))[0];
        let b = &split_messages(&encode("FIX.4.2", &f, b'|'))[0];
        assert_eq!(a.computed_checksum(), b.computed_checksum());
        assert_eq!(a.get(10), b.get(10));
    }

    #[test]
    fn dirty_lines() {
        let mk = |seq: u32| encode("FIX.4.4", &[(35, "0".into()), (49, "A".into()), (56, "B".into()), (34, seq.to_string())], b'|');
        let soh = |seq: u32| mk(seq).replace('|', "\x01");
        let log = format!(
            "INFO starting engine\r\n2026-12-18 09:30:00 [IN] {} <- ok\r\n\r\n{{\"raw\":\"{}\"}}\n{}{}\nerr: {}\nnot fix at all\n\u{FFFD}\u{FFFD} {}\n{}\n",
            mk(1),
            soh(2).replace('\x01', "\\u0001"),
            mk(3),
            mk(4).replace('|', "^A"),
            &mk(5)[..30],
            soh(6),
            mk(1)
        );
        let (msgs, h) = scan_log(&log);
        assert_eq!(h.messages, 6, "{h:?}");
        assert_eq!(h.repeated, 1);
        assert_eq!(h.noise_lines, 2);
        assert_eq!(h.truncated, 1);
        assert_eq!(h.trailing_junk, 1);
        assert_eq!(h.multi_message_lines, 1);
        assert_eq!(h.bad_byte_lines, 1);
        assert!(h.escaped_delims >= 2);
        for (i, raw) in msgs.iter().enumerate() {
            if i == 4 {
                assert!(raw.truncated);
                continue;
            }
            assert_eq!(raw.get(10).unwrap().parse::<u8>().unwrap(), raw.computed_checksum().unwrap(), "msg {i}: {}", raw.display_text());
            assert!(raw.problems.is_empty(), "msg {i}: {:?}", raw.problems);
        }
        assert_eq!(msgs[0].prefix, "2026-12-18 09:30:00 [IN]");
    }

    #[test]
    fn flags_bad_tokens() {
        let raw = &split_messages("8=FIX.4.4|9=5|35=0|abc|x1=2|10=000|")[0];
        assert_eq!(raw.problems.len(), 2);
    }
}
