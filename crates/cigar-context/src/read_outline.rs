//! A shorter Claude Code `Read` result for a whole large file: its opening lines plus an
//! outline of the rest.
//!
//! A full read of a long module or changelog puts every line into the session, and each later
//! model request reads it again. Most tasks need one function or one section of it. This
//! module keeps the first [`HEAD_LINES`] lines exactly as read, and lists every definition or
//! heading after them with its line number, so the model reads the part it needs with
//! `offset` and `limit`. Unlike [`crate::tool_output`], this drops text: it is used only
//! when the outline names enough places to find the rest, and a read that already asked for a
//! range is never changed.
//!
//! Claude Code keeps its own record of the full read, so a later `Edit` of any part of the
//! file still works.

use serde_json::{Map, Value};

/// A whole-file read shorter than this is left as it is.
const MINIMUM_BYTES: usize = 16 * 1024;
/// The lines kept exactly as read at the top of the file.
pub const HEAD_LINES: usize = 80;
/// An outline with fewer entries than this does not show where the rest is.
const MINIMUM_ENTRIES: usize = 3;
/// The most outline entries listed.
const MAXIMUM_ENTRIES: usize = 150;
/// The longest outline entry, in characters; longer lines are cut.
const MAXIMUM_ENTRY_CHARS: usize = 100;

/// Line openings that start a definition in the languages agents read most.
const DEFINITION_OPENINGS: &[&str] = &[
    "def ",
    "async def ",
    "class ",
    "fn ",
    "pub fn ",
    "pub(crate) fn ",
    "pub async fn ",
    "async fn ",
    "impl ",
    "impl<",
    "pub struct ",
    "pub enum ",
    "pub trait ",
    "struct ",
    "enum ",
    "trait ",
    "mod ",
    "pub mod ",
    "function ",
    "async function ",
    "export ",
    "func ",
    "interface ",
];

/// The shortened `Read` result and the note that tells the model where the rest of the file
/// is, or `None` when the payload is not a whole-file read of a large text file with an
/// outline worth showing.
///
/// A hook returns the first value as `hookSpecificOutput.updatedToolOutput` and the second as
/// `hookSpecificOutput.additionalContext`.
pub fn outlined_read_result(payload: &Map<String, Value>) -> Option<(Map<String, Value>, String)> {
    if payload.get("tool_name").and_then(Value::as_str) != Some("Read") {
        return None;
    }
    let input = payload.get("tool_input")?.as_object()?;
    let asked_for_range = ["offset", "limit"]
        .iter()
        .any(|key| input.get(*key).is_some_and(|value| !value.is_null()));
    if asked_for_range {
        return None;
    }
    let response = payload.get("tool_response")?.as_object()?;
    if response.get("type").and_then(Value::as_str) != Some("text") {
        return None;
    }
    let file = response.get("file")?.as_object()?;
    if file.get("startLine").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let content = file.get("content")?.as_str()?;
    if content.len() < MINIMUM_BYTES {
        return None;
    }
    let path = file
        .get("filePath")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let lines: Vec<&str> = content.split('\n').collect();
    let kept = lines.get(..HEAD_LINES)?;
    if lines.len() <= HEAD_LINES {
        return None;
    }
    let entries = outline(path, &lines);
    if entries.len() < MINIMUM_ENTRIES {
        return None;
    }
    let head = kept.join("\n") + "\n";
    let note = note(path, lines.len(), &entries);
    if head.len() + note.len() >= content.len() / 2 {
        return None;
    }
    let mut updated_file = file.clone();
    updated_file.insert("content".to_owned(), Value::String(head));
    updated_file.insert("numLines".to_owned(), Value::from(HEAD_LINES));
    let mut updated = response.clone();
    updated.insert("file".to_owned(), Value::Object(updated_file));
    Some((updated, note))
}

/// `(line number, line text)` for every definition or heading after the kept lines.
fn outline(path: &str, lines: &[&str]) -> Vec<(usize, String)> {
    let lower = path.to_ascii_lowercase();
    let markdown = lower.ends_with(".md") || lower.ends_with(".markdown");
    let underlined = lower.ends_with(".rst") || lower.ends_with(".txt");
    let mut entries = Vec::new();
    for (index, line) in lines.iter().enumerate().skip(HEAD_LINES) {
        let trimmed = line.trim_start();
        let heading = if markdown {
            trimmed.starts_with('#')
        } else if underlined {
            lines
                .get(index + 1)
                .is_some_and(|next| is_underline(line, next))
        } else {
            DEFINITION_OPENINGS
                .iter()
                .any(|opening| trimmed.starts_with(opening))
        };
        if heading {
            entries.push((index + 1, shorten(line.trim_end())));
        }
    }
    if entries.len() > MAXIMUM_ENTRIES {
        // Keep the top level first: nested definitions are found from their enclosing one.
        entries.retain(|(_, text)| !text.starts_with([' ', '\t']));
        entries.truncate(MAXIMUM_ENTRIES);
    }
    entries
}

/// Whether `next` underlines `line` as a reStructuredText or setext heading.
fn is_underline(line: &str, next: &str) -> bool {
    let title = line.trim_end();
    let rule = next.trim_end();
    let Some(mark) = rule.chars().next() else {
        return false;
    };
    !title.trim().is_empty()
        && "=-~^*#+".contains(mark)
        && rule.len() >= 3
        && rule.chars().all(|character| character == mark)
        && rule.chars().count() >= title.trim().chars().count()
}

fn shorten(text: &str) -> String {
    if text.chars().count() <= MAXIMUM_ENTRY_CHARS {
        return text.to_owned();
    }
    let cut: String = text.chars().take(MAXIMUM_ENTRY_CHARS).collect();
    format!("{cut}…")
}

fn note(path: &str, total: usize, entries: &[(usize, String)]) -> String {
    let mut note = format!(
        "CIGAR: the Read above shows lines 1-{HEAD_LINES} of {total} in {path}. \
         Outline of the rest (line: text):\n"
    );
    for (number, text) in entries {
        note.push_str(&format!("{number}: {text}\n"));
    }
    note.push_str("Read the part you need with offset and limit.");
    note
}

#[cfg(test)]
#[path = "read_outline_tests.rs"]
mod tests;
