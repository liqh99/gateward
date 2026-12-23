use crate::cfg::LogFileConfig;
use regex::Regex;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};

#[derive(Debug, Clone)]
pub struct ParsedLine {
    pub ip: String,
    pub path: String,
    pub status: u16,
}

#[derive(Default)]
struct ScanCursor {
    initialized: bool,
    offset: u64,
    /// 不足一行（尚未遇到 '\n'）的半行字节缓存
    pending: Vec<u8>,
}

struct ScanTarget {
    path: String,
    re: Regex,
    cursor: ScanCursor,
}

pub struct LogScanner {
    targets: Vec<ScanTarget>,
}

impl LogScanner {
    pub fn from_config(files: &[LogFileConfig]) -> Result<Self, regex::Error> {
        let mut targets = Vec::with_capacity(files.len());
        for f in files {
            targets.push(ScanTarget {
                path: f.path.clone(),
                re: Regex::new(&f.line_re)?,
                cursor: ScanCursor::default(),
            });
        }
        Ok(Self { targets })
    }

    /// 定时扫描所有日志文件；文件不存在或暂不可读时不报错
    pub fn scan(&mut self) -> Vec<ParsedLine> {
        let mut out = Vec::new();
        for target in &mut self.targets {
            scan_one(target, &mut out);
        }
        out
    }
}

fn scan_one(target: &mut ScanTarget, out: &mut Vec<ParsedLine>) {
    let meta = match fs::metadata(&target.path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            target.cursor = ScanCursor::default();
            return;
        }
        Err(e) => {
            log::warn!("stat log file {} failed: {e}", target.path);
            return;
        }
    };

    let cur_len = meta.len();

    if !target.cursor.initialized {
        target.cursor.initialized = true;
        target.cursor.offset = cur_len;
        target.cursor.pending.clear();
        return;
    }

    if cur_len < target.cursor.offset {
        target.cursor.offset = 0;
        target.cursor.pending.clear();
    }

    if cur_len == target.cursor.offset {
        return;
    }

    let mut file = match File::open(&target.path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => {
            log::warn!("open log file {} failed: {e}", target.path);
            return;
        }
    };

    if let Err(e) = file.seek(SeekFrom::Start(target.cursor.offset)) {
        log::warn!("seek log file {} failed: {e}", target.path);
        return;
    }

    let mut chunk = [0u8; 8192];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                target.cursor.offset += n as u64;
                target.cursor.pending.extend_from_slice(&chunk[..n]);
                drain_complete_lines(&target.re, &mut target.cursor.pending, out);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                log::warn!("read log file {} failed: {e}", target.path);
                break;
            }
        }
    }
}

fn drain_complete_lines(re: &Regex, pending: &mut Vec<u8>, out: &mut Vec<ParsedLine>) {
    let mut consumed = 0usize;

    while let Some(rel_pos) = pending[consumed..].iter().position(|&b| b == b'\n') {
        let line_end = consumed + rel_pos;
        let mut raw_line = &pending[consumed..line_end];
        if raw_line.ends_with(b"\r") {
            raw_line = &raw_line[..raw_line.len() - 1];
        }

        if let Ok(line_str) = std::str::from_utf8(raw_line) {
            if let Some(parsed) = parse_line(re, line_str) {
                out.push(parsed);
            }
        } else {
            log::warn!("skip non-utf8 log line");
        }

        consumed = line_end + 1;
    }

    if consumed > 0 {
        pending.drain(..consumed);
    }
}

fn parse_line(re: &Regex, line: &str) -> Option<ParsedLine> {
    let caps = re.captures(line)?;
    let ip = caps.name("ip")?.as_str().trim().to_string();
    let path = caps.name("path")?.as_str().trim().to_string();
    let status: u16 = caps.name("status")?.as_str().parse().ok()?;
    Some(ParsedLine { ip, path, status })
}
