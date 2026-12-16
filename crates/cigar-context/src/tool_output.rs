//! Lossless compaction of shell tool output before an agent shows it to the model.
//!
//! Every byte a tool returns stays in the session and is read again on each later model
//! request, so repetitive output is paid for many times. This module removes only text that
//! carries no information the model can use:
//!
//! - pytest progress lines made only of passing dots become `file.py [N passed] [x%]`; a line
//!   with any other outcome letter (F, E, s, x, X) is kept exactly;
//! - the pytest session banner rule and its `platform`, `cachedir` and `plugins` lines;
//! - the padding of pytest section rules (`===== 3 passed in 0.1s =====` becomes
//!   `== 3 passed in 0.1s ==`);
//! - the `index <blob>..<blob>` line in a `git diff` file header;
//! - in a pytest failure traceback, the source lines far above each `>` line (see
//!   [`crate::pytest_traceback`]). This is the one rule that drops file text rather than
//!   noise: the model has the file, and pytest names the file and line right below.
//!
//! pytest rewrites apply only to output that carries a pytest session marker, so ordinary
//! output that happens to contain a line of dots is never touched.

use serde_json::{Map, Value};

/// Below this many saved bytes the original output is kept unchanged.
const MINIMUM_SAVING: usize = 64;

/// The compacted copy of a Claude Code `PostToolUse` Bash result (`tool_response`), with every
/// other key kept, or `None` when the tool is not Bash, the result has an unknown shape, or
/// compaction saves too little to be worth replacing the original.
///
/// A hook replaces the result the model reads by returning this object as
/// `hookSpecificOutput.updatedToolOutput`.
pub fn compacted_bash_result(payload: &Map<String, Value>) -> Option<Map<String, Value>> {
    if payload.get("tool_name").and_then(Value::as_str) != Some("Bash") {
        return None;
    }
    let response = payload.get("tool_response")?.as_object()?;
    let mut updated = response.clone();
    let mut saved = 0_usize;
    for field in ["stdout", "stderr"] {
        let Some(text) = response.get(field).and_then(Value::as_str) else {
            continue;
        };
        let compact = compact(text);
        if compact.len() < text.len() {
            saved = saved.saturating_add(text.len() - compact.len());
            updated.insert(field.to_owned(), Value::String(compact));
        }
    }
    if saved < MINIMUM_SAVING {
        return None;
    }
    Some(updated)
}

/// The compacted form of one output stream. Text it has no rule for is returned unchanged.
pub fn compact(text: &str) -> String {
    let pytest = is_pytest_output(text);
    let mut out: Vec<String> = Vec::new();
    let mut run: Option<PassRun> = None;
    let mut in_diff_header = false;
    let mut in_session_header = false;
    let mut session_header_seen = false;
    for line in text.split('\n') {
        let trimmed = line.trim_end();
        if pytest && let Some(progress) = pass_progress(trimmed) {
            match (&mut run, progress.file) {
                (Some(current), None) => current.absorb(&progress),
                _ => {
                    if let Some(done) = run.take() {
                        out.push(done.render());
                    }
                    run = Some(PassRun::start(&progress));
                }
            }
            continue;
        }
        if let Some(done) = run.take() {
            out.push(done.render());
        }
        if trimmed.starts_with("diff --git ") {
            in_diff_header = true;
        } else if trimmed.starts_with("@@") || trimmed.starts_with("--- ") {
            in_diff_header = false;
        } else if in_diff_header && is_index_line(trimmed) {
            continue;
        }
        if pytest {
            // Banner lines are dropped only inside the session header, so a
            // `plugins:` or `cachedir:` line printed by a test is kept. Only
            // the first session-start rule opens the header; a later one was
            // printed by a test (or a nested pytester run) and is kept as is.
            if !session_header_seen
                && trimmed.starts_with("===")
                && trimmed.contains(" test session starts ")
            {
                in_session_header = true;
                session_header_seen = true;
                continue;
            }
            if in_session_header && is_header_end(trimmed) {
                in_session_header = false;
            }
            if in_session_header && is_banner_line(trimmed) {
                continue;
            }
            if let Some(rule) = shortened_rule(trimmed) {
                out.push(rule);
                continue;
            }
        }
        out.push(line.to_owned());
    }
    if let Some(done) = run.take() {
        out.push(done.render());
    }
    if pytest {
        out = crate::pytest_traceback::trim_failure_sources(out);
    }
    out.join("\n")
}

/// Consecutive pure-pass progress lines of one test file.
struct PassRun {
    file: String,
    passed: usize,
    percent: String,
}

impl PassRun {
    fn start(progress: &Progress<'_>) -> Self {
        Self {
            file: progress.file.unwrap_or_default().to_owned(),
            passed: progress.dots,
            percent: progress.percent.unwrap_or_default().to_owned(),
        }
    }

    fn absorb(&mut self, progress: &Progress<'_>) {
        self.passed = self.passed.saturating_add(progress.dots);
        if let Some(percent) = progress.percent {
            percent.clone_into(&mut self.percent);
        }
    }

    fn render(&self) -> String {
        let mut line = String::new();
        if !self.file.is_empty() {
            line.push_str(&self.file);
            line.push(' ');
        }
        line.push_str(&format!("[{} passed]", self.passed));
        if !self.percent.is_empty() {
            line.push(' ');
            line.push_str(&self.percent);
        }
        line
    }
}

struct Progress<'a> {
    file: Option<&'a str>,
    dots: usize,
    percent: Option<&'a str>,
}

/// A pytest progress line whose every outcome is a pass: `[file.py ]....[ [ NN%]]`.
fn pass_progress(line: &str) -> Option<Progress<'_>> {
    let (body, percent) = match line.rfind('[') {
        Some(open) if line.ends_with("%]") => {
            let percent = line.get(open..)?;
            let digits = percent.get(1..percent.len() - 2)?.trim_start();
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            (line.get(..open)?.trim_end(), Some(percent))
        }
        _ => (line, None),
    };
    let (file, dots) = match body.rsplit_once(' ') {
        Some((file, dots)) => {
            let file = file.trim_end();
            if file.contains(' ') || !file.ends_with(".py") {
                return None;
            }
            (Some(file), dots)
        }
        None => (None, body),
    };
    if dots.is_empty() || !dots.bytes().all(|byte| byte == b'.') {
        return None;
    }
    Some(Progress {
        file,
        dots: dots.len(),
        percent,
    })
}

fn is_pytest_output(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_end();
        (line.starts_with('=') && line.contains(" test session starts "))
            || (line.starts_with("===")
                && line.ends_with("===")
                && (line.contains(" passed")
                    || line.contains(" failed")
                    || line.contains(" error"))
                && line.contains(" in "))
    })
}

/// The first line after pytest's session header: the collection count or a blank line.
fn is_header_end(line: &str) -> bool {
    line.is_empty() || line.starts_with("collected ") || line.starts_with("collecting ")
}

fn is_banner_line(line: &str) -> bool {
    (line.starts_with("platform ") && line.contains(" -- Python "))
        || line.starts_with("cachedir: ")
        || line.starts_with("plugins: ")
}

/// `===== title =====` (also `_` and `-` rules) with its padding cut to two characters.
fn shortened_rule(line: &str) -> Option<String> {
    let mark = line
        .chars()
        .next()
        .filter(|mark| matches!(mark, '=' | '_' | '-'))?;
    let lead = line
        .chars()
        .take_while(|character| *character == mark)
        .count();
    let tail = line
        .chars()
        .rev()
        .take_while(|character| *character == mark)
        .count();
    if lead < 4 || tail < 4 || lead + tail >= line.len() {
        return None;
    }
    let title = line.get(lead..line.len() - tail)?;
    let title = title.strip_prefix(' ')?.strip_suffix(' ')?;
    if title.trim().is_empty() {
        return None;
    }
    let edge: String = [mark, mark].iter().collect();
    Some(format!("{edge} {title} {edge}"))
}

/// `index 1a2b3c4..5d6e7f8` with an optional six-digit mode.
fn is_index_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("index ") else {
        return false;
    };
    let (range, mode) = match rest.split_once(' ') {
        Some((range, mode)) => (range, Some(mode)),
        None => (rest, None),
    };
    let hex = |part: &str| part.len() >= 7 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    let range_ok = range
        .split_once("..")
        .is_some_and(|(old, new)| hex(old) && hex(new));
    let mode_ok =
        mode.is_none_or(|mode| mode.len() == 6 && mode.bytes().all(|byte| byte.is_ascii_digit()));
    range_ok && mode_ok
}

#[cfg(test)]
#[path = "tool_output_tests.rs"]
mod tests;
