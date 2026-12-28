//! Shorter pytest failure tracebacks.
//!
//! pytest's default (`--tb=long`) traceback prints the whole source of every function a
//! failure passes through above its `>` line: a 40-line test prints all 40 lines, and a
//! failure inside a library prints that library function too. The model already has these
//! files, and pytest names the file and line of every entry right below it, so the lines far
//! above the `>` line repeat what one read of that file shows.
//!
//! [`trim_failure_sources`] keeps, for each entry, the function's `def` line and the last
//! [`KEPT_SOURCE_LINES`] lines before `>`, and puts one marker line in place of the rest. The
//! `>` line, every `E` line, local-variable and fixture lines, and the `file:line` reference
//! stay exactly as pytest printed them. Only text inside a `FAILURES` or `ERRORS` section is
//! read, and only in output the caller already recognised as pytest output.

/// Source lines kept directly above each `>` line.
pub(crate) const KEPT_SOURCE_LINES: usize = 3;

/// Fewest dropped lines worth a marker line.
const MINIMUM_DROPPED_LINES: usize = 2;

/// `lines` with the far source context of every failure entry replaced by a marker line.
pub(crate) fn trim_failure_sources(lines: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_failures = false;
    let mut in_traceback = false;
    let mut rest = lines.as_slice();
    while let Some((line, after)) = rest.split_first() {
        if let Some(title) = rule_title(line) {
            in_failures = title == "FAILURES" || title == "ERRORS";
            in_traceback = false;
        } else if is_entry_header(line) {
            in_traceback = in_failures;
        } else if line.starts_with("--") {
            // `--- Captured stdout call ---` and similar (`-- Captured stdout call --`
            // once `compact` has cut the rule padding): what follows was printed by
            // the test, not by pytest, until the next entry starts.
            in_traceback = false;
        } else if in_traceback && is_source_line(line) && !line.trim().is_empty() {
            let length = rest
                .iter()
                .position(|candidate| !is_source_line(candidate))
                .unwrap_or(rest.len());
            let (block, following) = rest.split_at_checked(length).unwrap_or((rest, &[]));
            if following.first().is_some_and(|next| next.starts_with('>')) {
                push_trimmed(&mut out, block);
            } else {
                out.extend_from_slice(block);
            }
            rest = following;
            continue;
        }
        out.push(line.clone());
        rest = after;
    }
    out
}

/// One entry's source lines above its `>` line, with the middle replaced by a marker.
fn push_trimmed(out: &mut Vec<String>, block: &[String]) {
    let (head, body) = match block.split_first() {
        Some((first, body)) if is_def_line(first) => (Some(first), body),
        _ => (None, block),
    };
    let dropped = body.len().saturating_sub(KEPT_SOURCE_LINES);
    if dropped < MINIMUM_DROPPED_LINES {
        out.extend_from_slice(block);
        return;
    }
    let tail = body.get(dropped..).unwrap_or_default();
    out.extend(head.cloned());
    out.push(format!(
        "    [... {dropped} source lines; the file and line are named below]"
    ));
    out.extend_from_slice(tail);
}

/// The `____ test_name ____` line that opens each failure entry.
fn is_entry_header(line: &str) -> bool {
    let line = line.trim_end();
    line.len() > 6 && line.starts_with("__") && line.ends_with("__") && line.contains(' ')
}

/// A traceback source line: indented four spaces, or blank inside a function body.
fn is_source_line(line: &str) -> bool {
    line.starts_with("    ") || line.is_empty()
}

fn is_def_line(line: &str) -> bool {
    let code = line.trim_start();
    code.starts_with("def ") || code.starts_with("async def ")
}

/// The title of a `=`-rule line (`== FAILURES ==`, `===== 1 failed in 0.1s =====`).
fn rule_title(line: &str) -> Option<&str> {
    let line = line.trim_end();
    let body = line.trim_start_matches('=');
    let title = body.trim_end_matches('=');
    let lead = line.len() - body.len();
    let tail = body.len() - title.len();
    if lead < 2 || tail < 2 {
        return None;
    }
    let title = title.strip_prefix(' ')?.strip_suffix(' ')?;
    (!title.trim().is_empty()).then_some(title)
}

#[cfg(test)]
#[path = "pytest_traceback_tests.rs"]
mod tests;
