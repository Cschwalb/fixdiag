use fixdiag::dict::{Dictionary, Severity};
use fixdiag::gen::{generate, Fault, GenConfig};
use fixdiag::render::{render_message, Style};
use fixdiag::rootcause::{report, trace, ReportOpts};
use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

const USAGE: &str = "fixdiag - FIX 4.2/4.4 diagnostic engine

USAGE:
  fixdiag dict    <dictionary.xml>                 compile a dictionary and print stats or errors
  fixdiag validate [OPTS] <log|->                  validate every message, show malformed ones annotated
        --all                                      show every message, not only the bad ones
        --limit N                                  show at most N messages (default 20)
  fixdiag replay  [OPTS] <log|->                   replay order lifecycles and rank root causes
        --top N                                    root causes to show (default 5)
        --examples N                               example findings per cause (default 4)
        --html FILE                                also write the report as a self-contained web page
  fixdiag serve   [--port 8042] [FOLDER|FILE]...    local web app: choose a log, read its report in the browser
  fixdiag trace   [OPTS] <ClOrdID> <log|->         timeline of one order and its cancel/replace chain
  fixdiag gen     [--orders N] [--seed S] [--fix 4.2|4.4] [--soh] [--dirty] [--fault NAME[=RATE]]... [-o FILE]
        faults: gap dupfill avgpx leaves stale utf8 noprice   (ground truth goes to stderr)
        --dirty                                    wrap the log in realistic noise (app log lines, mixed
                                                   delimiters, JSON wrappers, CRLF, trailing text, a few cut-off lines)

Logs can be dirty: any line prefix, non-FIX lines, CRLF, several messages per line, SOH / | / ^A /
<SOH> / \\x01 / \\u0001 delimiters, trailing text after CheckSum, cut-off lines and invalid UTF-8.

COMMON OPTS:
  --dict FILE      use this dictionary (default: built-in subset picked from BeginString)
  --no-color       plain output (also when stdout is not a terminal)

Exit status: 0 clean, 1 problems found, 2 usage or input error.";

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(v: Vec<String>) -> Args {
        let takes = ["--dict", "--limit", "--top", "--examples", "--orders", "--seed", "--fix", "--fault", "-o", "--html", "--port"];
        let mut pos = Vec::new();
        let mut flags = Vec::new();
        let mut it = v.into_iter();
        while let Some(a) = it.next() {
            if takes.contains(&a.as_str()) {
                let val = it.next();
                flags.push((a, val));
            } else if a.starts_with("--") {
                match a.split_once('=') {
                    Some((k, val)) => flags.push((k.to_string(), Some(val.to_string()))),
                    None => flags.push((a, None)),
                }
            } else {
                pos.push(a);
            }
        }
        Args { pos, flags }
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|(f, _)| f == k)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.iter().rev().find(|(f, _)| f == k).and_then(|(_, v)| v.as_deref())
    }
    fn all(&self, k: &str) -> Vec<&str> {
        self.flags.iter().filter(|(f, _)| f == k).filter_map(|(_, v)| v.as_deref()).collect()
    }
    fn num(&self, k: &str, default: usize) -> Result<usize, String> {
        match self.get(k) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("{k} needs a number, got '{v}'")),
        }
    }
}

fn read_input(path: &str) -> Result<String, String> {
    let bytes = if path == "-" {
        let mut b = Vec::new();
        std::io::stdin().read_to_end(&mut b).map_err(|e| e.to_string())?;
        b
    } else {
        std::fs::read(path).map_err(|e| format!("{path}: {e}"))?
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn dictionaries(args: &Args, input: &str) -> Result<Vec<Dictionary>, String> {
    if let Some(p) = args.get("--dict") {
        let src = read_input(p)?;
        return Dictionary::compile(&src).map(|d| vec![d]).map_err(|errs| {
            let lines: Vec<String> = errs.iter().map(|e| format!("  {p}:{e}")).collect();
            format!("dictionary has {} error(s):\n{}", errs.len(), lines.join("\n"))
        });
    }
    Ok(fixdiag::builtin_dicts(input))
}

fn style(args: &Args) -> Style {
    Style { color: !args.has("--no-color") && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() }
}

fn run() -> Result<bool, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "-h" || argv[0] == "--help" || argv[0] == "help" {
        println!("{USAGE}");
        return Ok(true);
    }
    let cmd = argv[0].clone();
    let args = Args::parse(argv[1..].to_vec());
    let st = style(&args);
    let mut out = std::io::stdout().lock();
    let mut w = |s: &str| {
        let _ = out.write_all(s.as_bytes());
    };

    match cmd.as_str() {
        "dict" => {
            let p = args.pos.first().ok_or("dict needs a file")?;
            let src = read_input(p)?;
            match Dictionary::compile(&src) {
                Ok(d) => {
                    w(&format!("{} ok\n{}\n", p, d.stats()));
                    Ok(true)
                }
                Err(errs) => {
                    for e in &errs {
                        w(&format!("{p}:{e}\n"));
                    }
                    w(&format!("{} error(s)\n", errs.len()));
                    Ok(false)
                }
            }
        }
        "validate" => {
            let p = args.pos.first().ok_or("validate needs a log file or -")?;
            let input = read_input(p)?;
            let ds = dictionaries(&args, &input)?;
            let dict = &ds[0];
            let (msgs, hygiene) = fixdiag::msg::scan_log(&input);
            let vals: Vec<_> = msgs
                .iter()
                .map(|m| fixdiag::validate::validate(ds.iter().find(|d| Some(d.begin_string.as_str()) == m.get(8)).unwrap_or(dict), m))
                .collect();
            if !hygiene.is_clean() {
                w(&format!("{}\n\n", st.dim(&format!("input: {}", hygiene.summary()))));
            }
            let limit = args.num("--limit", 20)?;
            let all = args.has("--all");
            let mut shown = 0;
            let mut bad = 0;
            let mut warn = 0;
            for (m, v) in msgs.iter().zip(&vals) {
                let has_e = v.has_errors();
                let has_w = v.count(Severity::Warning) > 0;
                bad += has_e as usize;
                warn += (!has_e && has_w) as usize;
                if (all || has_e || has_w) && shown < limit {
                    let d = ds.iter().find(|d| Some(d.begin_string.as_str()) == m.get(8)).unwrap_or(dict);
                    w(&render_message(d, m, v, st));
                    w("\n");
                    shown += 1;
                }
            }
            let hidden = (if all { msgs.len() } else { bad + warn }).saturating_sub(shown);
            if hidden > 0 {
                w(&format!("({hidden} more not shown; use --limit)\n"));
            }
            let summary = format!("{} message(s) checked against {}: {} invalid, {} with warnings", msgs.len(), dict.begin_string, bad, warn);
            w(&format!("{}\n", if bad > 0 { st.red(&summary) } else { st.green(&summary) }));
            Ok(bad == 0)
        }
        "replay" => {
            let p = args.pos.first().ok_or("replay needs a log file or -")?;
            let input = read_input(p)?;
            let ds = dictionaries(&args, &input)?;
            let refs: Vec<&Dictionary> = ds.iter().collect();
            let dict = &ds[0];
            let (msgs, vals, r) = fixdiag::diagnose_full(&refs, &input);
            let opts = ReportOpts { top: args.num("--top", 5)?, examples: args.num("--examples", 4)?, style: st };
            w(&report(dict, &msgs, &r, &opts));
            if let Some(out) = args.get("--html") {
                let name = std::path::Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.clone());
                let source = if p == "-" { "stdin" } else { name.as_str() };
                let page = fixdiag::html::html_report(dict, &msgs, &vals, &r, &fixdiag::html::PageOpts { source, served: false });
                std::fs::write(out, page).map_err(|e| format!("{out}: {e}"))?;
                w(&format!("\nwrote {out}\n"));
            }
            Ok(!r.findings.iter().any(|f| f.severity != Severity::Info))
        }
        "trace" => {
            let (Some(id), Some(p)) = (args.pos.first(), args.pos.get(1)) else {
                return Err("trace needs <ClOrdID> <log>".into());
            };
            let input = read_input(p)?;
            let ds = dictionaries(&args, &input)?;
            let refs: Vec<&Dictionary> = ds.iter().collect();
            let dict = &ds[0];
            let (msgs, r) = fixdiag::diagnose_multi(&refs, &input);
            match trace(dict, &msgs, &r, id, st) {
                Some(t) => {
                    w(&t);
                    Ok(true)
                }
                None => Err(format!("ClOrdID {id} not found in {p}")),
            }
        }
        "gen" => {
            let mut cfg = GenConfig::default();
            cfg.orders = args.num("--orders", cfg.orders)?;
            cfg.seed = args.num("--seed", 42)? as u64;
            cfg.begin_string = match args.get("--fix").unwrap_or("4.4") {
                "4.2" => "FIX.4.2".into(),
                "4.4" => "FIX.4.4".into(),
                o => return Err(format!("--fix must be 4.2 or 4.4, got {o}")),
            };
            if args.has("--soh") {
                cfg.delim = 0x01;
            }
            cfg.dirty = args.has("--dirty");
            for f in args.all("--fault") {
                cfg.faults.push(Fault::parse(f)?);
            }
            let g = generate(&cfg);
            match args.get("-o") {
                Some(path) => std::fs::write(path, &g.log).map_err(|e| format!("{path}: {e}"))?,
                None => w(&g.log),
            }
            eprintln!("generated {} messages for {} orders ({}, seed {})", g.messages, cfg.orders, cfg.begin_string, cfg.seed);
            if g.truth.is_empty() {
                eprintln!("no faults injected");
            } else {
                eprintln!("injected {} fault(s):", g.truth.len());
                for t in &g.truth {
                    eprintln!("  {t}");
                }
            }
            Ok(true)
        }
        "serve" => {
            let dict = match args.get("--dict") {
                Some(_) => Some(dictionaries(&args, "")?.remove(0)),
                None => None,
            };
            let port = args.num("--port", 8042)? as u16;
            fixdiag::serve::Server::new(fixdiag::serve::roots_from(&args.pos), dict).run(port)?;
            Ok(true)
        }
        other => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("fixdiag: {e}");
            ExitCode::from(2)
        }
    }
}
