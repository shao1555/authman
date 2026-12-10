//! File helpers for providers.
//!
//! Parse errors deliberately drop the parser's message: TOML errors quote the
//! offending source line, which could be a token (ADR 0003).

use std::io;
use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDate, Utc};
use serde::de::DeserializeOwned;

use crate::provider::DetectError;

/// Credential files are small; refuse anything absurd instead of reading it.
const MAX_FILE_SIZE: u64 = 16 * 1024 * 1024;

/// Read a file as text. `Ok(None)` when it does not exist.
pub fn read_text(path: &Path) -> Result<Option<String>, DetectError> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(DetectError::io(path, &e)),
    };
    if meta.len() > MAX_FILE_SIZE {
        return Err(DetectError::Format { path: path.to_path_buf() });
    }
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(s))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(DetectError::Format { path: path.to_path_buf() }),
        Err(e) => Err(DetectError::io(path, &e)),
    }
}

/// Read JSON into a type that names only the metadata fields it needs.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, DetectError> {
    read_text(path)?
        .map(|s| serde_json::from_str(&s).map_err(|_| DetectError::Format { path: path.to_path_buf() }))
        .transpose()
}

pub fn read_toml<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, DetectError> {
    read_text(path)?
        .map(|s| toml::from_str(&s).map_err(|_| DetectError::Format { path: path.to_path_buf() }))
        .transpose()
}

/// `*.json` files directly in `dir`, sorted. Empty when `dir` is missing.
pub fn json_files(dir: &Path) -> Result<Vec<PathBuf>, DetectError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(DetectError::io(dir, &e)),
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && p.is_file())
        .collect();
    files.sort();
    Ok(files)
}

/// Parse the timestamp styles CLIs write: RFC 3339, AWS's old `...UTC`
/// suffix, and plain dates (treated as the end of that day, UTC).
pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Some(base) = s.strip_suffix("UTC") {
        return parse_time(&format!("{}Z", base.trim_end()));
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return Some(d.and_hms_opt(23, 59, 59)?.and_utc());
    }
    None
}

/// Milliseconds since the Unix epoch.
pub fn from_millis(ms: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms)
}

/// Existing paths among `candidates`.
pub fn existing(candidates: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    candidates.into_iter().filter(|p| p.exists()).collect()
}

/// Minimal INI reader for `~/.aws/config` style files: yields
/// `(section, key)` pairs whose key matches `want`, with the value only when
/// `keep_value` is true. Values of other keys are never retained.
pub fn ini_entries(text: &str, want: impl Fn(&str) -> bool, keep_value: bool) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if want(k) {
                out.push((section.clone(), k.to_string(), keep_value.then(|| v.trim().to_string())));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_time_formats() {
        assert!(parse_time("2026-12-10T09:06:23Z").is_some());
        assert!(parse_time("2026-12-10T04:19:24.287Z").is_some());
        assert!(parse_time("2026-12-10T09:06:23+00:00").is_some());
        assert_eq!(parse_time("2026-12-10T09:06:23UTC"), parse_time("2026-12-10T09:06:23Z"));
        assert!(parse_time("2024-02-17").is_some());
        assert!(parse_time("nope").is_none());
    }

    #[test]
    fn ini_drops_unwanted_values() {
        let text = "[default]\naws_access_key_id = AKIA\naws_secret_access_key = SECRET\n[profile x]\nsso_start_url = https://x\n";
        let e = ini_entries(text, |k| k == "aws_access_key_id", false);
        assert_eq!(e, vec![("default".into(), "aws_access_key_id".into(), None)]);
    }
}
