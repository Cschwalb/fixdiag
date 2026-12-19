//! fixdiag: a FIX 4.2/4.4 diagnostic engine.
//!
//! * `dict`      compiles a QuickFIX-style XML dictionary subset into validators
//! * `msg`       wire parsing with byte offsets, BodyLength and CheckSum
//! * `validate`  dictionary validation: types, enums, groups, conditional rules
//! * `render`    tag names instead of numbers, malformed fields highlighted
//! * `lifecycle` session replay and order state machine (CumQty/LeavesQty/AvgPx)
//! * `rootcause` ranks the likely root cause of what the replay found
//! * `gen`       synthetic sessions with injectable faults

pub mod dict;
pub mod gen;
pub mod html;
pub mod lifecycle;
pub mod msg;
pub mod render;
pub mod rootcause;
pub mod serve;
pub mod validate;
pub mod xml;

use dict::Dictionary;
use msg::RawMessage;
use validate::Validated;

/// Split a log into messages and validate each one.
pub fn load(dict: &Dictionary, input: &str) -> (Vec<RawMessage>, Vec<Validated>) {
    let (m, v, _) = load_with_hygiene(dict, input);
    (m, v)
}

/// Like `load`, plus what the scanner had to clean up in the input.
pub fn load_with_hygiene(dict: &Dictionary, input: &str) -> (Vec<RawMessage>, Vec<Validated>, msg::Hygiene) {
    let (msgs, h) = msg::scan_log(input);
    let vals = msgs.iter().map(|m| validate::validate(dict, m)).collect();
    (msgs, vals, h)
}

/// Load, validate and replay in one go.
pub fn diagnose(dict: &Dictionary, input: &str) -> (Vec<RawMessage>, lifecycle::Replay) {
    diagnose_multi(&[dict], input)
}

/// Like `diagnose`, but each message is validated against the dictionary whose
/// BeginString it carries, so FIX 4.2 and 4.4 sessions can share one log.
/// The first dictionary is the fallback and is used for field names.
pub fn diagnose_multi(dicts: &[&Dictionary], input: &str) -> (Vec<RawMessage>, lifecycle::Replay) {
    let (m, _, r) = diagnose_full(dicts, input);
    (m, r)
}

/// `diagnose_multi`, also returning each message's validation result.
pub fn diagnose_full(dicts: &[&Dictionary], input: &str) -> (Vec<RawMessage>, Vec<Validated>, lifecycle::Replay) {
    let (msgs, h) = msg::scan_log(input);
    let pick = |m: &RawMessage| -> &Dictionary {
        let bs = m.get(8).unwrap_or("");
        dicts.iter().find(|d| d.begin_string == bs).copied().unwrap_or(dicts[0])
    };
    let vals: Vec<Validated> = msgs.iter().map(|m| validate::validate(pick(m), m)).collect();
    let mut r = lifecycle::replay(dicts[0], &msgs, &vals);
    r.hygiene = h;
    (msgs, vals, r)
}

/// Both built-in dictionaries, the one most used in `input` first.
pub fn builtin_dicts(input: &str) -> Vec<Dictionary> {
    let n42 = input.matches("8=FIX.4.2").count();
    let n44 = input.matches("8=FIX.4.4").count();
    let (a, b) = if n42 > n44 { ("FIX.4.2", "FIX.4.4") } else { ("FIX.4.4", "FIX.4.2") };
    vec![Dictionary::builtin(a).unwrap(), Dictionary::builtin(b).unwrap()]
}
