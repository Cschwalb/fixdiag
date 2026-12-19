//! `fixdiag serve`: a small local web app. The first page lists the log files
//! found in the given folders; opening one runs the diagnosis and shows the
//! same report as `replay --html`. Listens on 127.0.0.1 only. std only.

use crate::dict::Dictionary;
use crate::html::{html_report, PageOpts};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

const EXTS: [&str; 6] = ["log", "txt", "fix", "out", "messages", "dat"];

pub struct Server {
    roots: Vec<PathBuf>,
    dict: Option<Dictionary>,
    cache: HashMap<PathBuf, (SystemTime, u64, String)>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn human(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.0} KB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

impl Server {
    pub fn new(roots: Vec<PathBuf>, dict: Option<Dictionary>) -> Server {
        Server { roots, dict, cache: HashMap::new() }
    }

    fn files(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for r in &self.roots {
            if r.is_file() {
                out.push(r.clone());
            } else if let Ok(rd) = std::fs::read_dir(r) {
                let mut v: Vec<PathBuf> = rd
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()).is_some_and(|e| EXTS.contains(&e.to_ascii_lowercase().as_str())))
                    .collect();
                v.sort();
                out.extend(v);
            }
        }
        out
    }

    fn index(&self) -> String {
        let files = self.files();
        let rows: String = files
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let dir = p.parent().map(|d| d.display().to_string()).unwrap_or_default();
                format!(
                    "<tr><td><a href=\"/report/{i}\">{}</a></td><td class=\"m\">{}</td><td class=\"n\">{}</td></tr>",
                    esc(&name),
                    esc(&dir),
                    human(size)
                )
            })
            .collect();
        let roots: Vec<String> = self.roots.iter().map(|r| esc(&r.display().to_string())).collect();
        format!(
            r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Choose logs · fixdiag</title>
<style>:root{{color-scheme:dark light;--bg:light-dark(#f6f7f8,#15171a);--ink:light-dark(#14171a,#e6e9ec);--mute:light-dark(#56606a,#9aa3ab);--line:light-dark(#d6dbe0,#2c3137);--link:light-dark(#0a62b0,#6cb8f0)}}
body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 "IBM Plex Sans",system-ui,sans-serif;padding:28px max(3vw,16px)}}h1{{font-size:26px;margin:0 0 6px}}p{{color:var(--mute);margin:0 0 18px}}
table{{width:100%;max-width:1000px;border-collapse:collapse}}td,th{{padding:10px;border-bottom:1px solid var(--line);text-align:left}}th{{color:var(--mute);font-weight:400}}.n{{text-align:right;white-space:nowrap}}.m{{color:var(--mute);font-size:14px;overflow-wrap:anywhere}}a{{color:var(--link);font-size:17px}}</style></head>
<body><h1>Choose logs</h1><p>Log files in {}. Opening one runs the full diagnosis; large files take a few seconds the first time.</p>
<table><thead><tr><th>File</th><th>Folder</th><th class="n">Size</th></tr></thead><tbody>{}</tbody></table>{}</body></html>"#,
            roots.join(", "),
            rows,
            if files.is_empty() { "<p style=\"margin-top:16px\">No .log, .txt, .fix, .out, .messages or .dat files here. Start fixdiag serve with a folder or a file.</p>" } else { "" }
        )
    }

    fn report(&mut self, i: usize) -> Result<String, String> {
        let files = self.files();
        let p = files.get(i).ok_or("no such log")?.clone();
        let meta = std::fs::metadata(&p).map_err(|e| e.to_string())?;
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if let Some((t, len, page)) = self.cache.get(&p) {
            if *t == mtime && *len == meta.len() {
                return Ok(page.clone());
            }
        }
        let started = Instant::now();
        let bytes = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let input = String::from_utf8_lossy(&bytes);
        let builtins;
        let dicts: Vec<&Dictionary> = match &self.dict {
            Some(d) => vec![d],
            None => {
                builtins = crate::builtin_dicts(&input);
                builtins.iter().collect()
            }
        };
        let (msgs, vals, r) = crate::diagnose_full(&dicts, &input);
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let page = html_report(dicts[0], &msgs, &vals, &r, &PageOpts { source: &name, served: true });
        eprintln!("diagnosed {} ({} messages) in {:.1}s", p.display(), msgs.len(), started.elapsed().as_secs_f64());
        self.cache.insert(p, (mtime, meta.len(), page.clone()));
        Ok(page)
    }

    fn handle(&mut self, mut s: TcpStream) {
        let mut line = String::new();
        let mut rd = BufReader::new(match s.try_clone() {
            Ok(c) => c,
            Err(_) => return,
        });
        if rd.read_line(&mut line).is_err() {
            return;
        }
        // Drain headers.
        let mut h = String::new();
        while rd.read_line(&mut h).is_ok_and(|n| n > 2) {
            h.clear();
        }
        let path = line.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/").to_string();
        let (status, body) = if path == "/" {
            ("200 OK", self.index())
        } else if let Some(n) = path.strip_prefix("/report/").and_then(|n| n.parse::<usize>().ok()) {
            match self.report(n) {
                Ok(b) => ("200 OK", b),
                Err(e) => ("404 Not Found", format!("<!DOCTYPE html><p>{}</p><p><a href=\"/\">Choose logs</a></p>", esc(&e))),
            }
        } else {
            ("404 Not Found", "<!DOCTYPE html><p>Not found. <a href=\"/\">Choose logs</a></p>".to_string())
        };
        let _ = write!(
            s,
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(body.as_bytes());
    }

    pub fn run(mut self, port: u16) -> Result<(), String> {
        let l = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
        eprintln!("fixdiag serving {} log file(s) at http://127.0.0.1:{port}/  (Ctrl-C to stop)", self.files().len());
        for s in l.incoming().flatten() {
            self.handle(s);
        }
        Ok(())
    }
}

pub fn roots_from(args: &[String]) -> Vec<PathBuf> {
    if args.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        args.iter().map(|a| Path::new(a).to_path_buf()).collect()
    }
}
