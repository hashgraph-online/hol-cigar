//! Sections of prose and data files: Markdown headings, CSV rows, JSON, YAML and TOML
//! keys, email messages, HTML headings and plain paragraphs.

use crate::sections::{Section, SectionKind};

const NAME_CHARS: usize = 80;
/// Keys whose string value names a list element (`{"name": "Team", ...}`).
const NAMING_KEYS: [&str; 8] = [
    "name", "title", "id", "sku", "slug", "key", "label", "email",
];

fn section(index: usize, kind: SectionKind, name: &str, depth: usize) -> Section {
    let name: String = name.trim().chars().take(NAME_CHARS).collect();
    Section {
        line: index.saturating_add(1),
        kind,
        name,
        depth,
    }
}

/// Markdown: ATX (`## Title`) and setext (`Title` over `===`) headings outside code
/// fences. Front matter (`---` ... `---` at the top) is the header.
pub(crate) fn markdown(lines: &[&str]) -> (usize, Vec<Section>) {
    let header = front_matter(lines);
    let mut found = Vec::new();
    let mut fence: Option<&str> = None;
    for (index, line) in lines.iter().enumerate().skip(header) {
        let trimmed = line.trim_start();
        if let Some(mark) = fence {
            if trimmed.starts_with(mark) {
                fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fence = trimmed.get(..3);
            continue;
        }
        let level = trimmed.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&level) && trimmed.chars().nth(level).is_some_and(char::is_whitespace) {
            let name = trimmed
                .get(level..)
                .unwrap_or("")
                .trim()
                .trim_end_matches('#');
            found.push(section(index, SectionKind::Heading, name, level));
            continue;
        }
        let under = trimmed.trim_end();
        let setext = !under.is_empty()
            && (under.chars().all(|c| c == '=') || under.chars().all(|c| c == '-'));
        if setext && index > header {
            let above = lines.get(index.wrapping_sub(1)).map_or("", |l| l.trim());
            let is_text = !above.is_empty() && !above.starts_with(['-', '*', '>', '#', '|']);
            if is_text && !found.iter().any(|s: &Section| s.line == index) {
                let level = if under.starts_with('=') { 1 } else { 2 };
                found.push(section(
                    index.wrapping_sub(1),
                    SectionKind::Heading,
                    above,
                    level,
                ));
            }
        }
    }
    (header, found)
}

fn front_matter(lines: &[&str]) -> usize {
    if lines.first().map(|l| l.trim_end()) != Some("---") {
        return 0;
    }
    lines
        .iter()
        .skip(1)
        .position(|l| l.trim_end() == "---")
        .map_or(0, |end| end.saturating_add(2))
}

/// CSV or TSV: one section per record, named by its first field. A quoted field may
/// span lines; a record starts only outside quotes.
pub(crate) fn rows(lines: &[&str], separator: char) -> Vec<Section> {
    let mut found = Vec::new();
    let mut open = false;
    for (index, line) in lines.iter().enumerate().skip(1) {
        if !open && !line.trim().is_empty() {
            found.push(section(
                index,
                SectionKind::Row,
                &first_field(line, separator),
                0,
            ));
        }
        if line.chars().filter(|c| *c == '"').count() % 2 == 1 {
            open = !open;
        }
    }
    found
}

fn first_field(line: &str, separator: char) -> String {
    let line = line.trim_start();
    if let Some(rest) = line.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").to_owned();
    }
    line.split(separator).next().unwrap_or("").to_owned()
}

/// JSON: keys of the top object (or elements of the top array). When the top holds a
/// single key, its children are sections too, so `{"plans": [...]}` splits per plan.
/// List elements are named by a naming key such as `"name"`.
pub(crate) fn json(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    let (mut depth, mut in_string, mut escaped) = (0_usize, false, false);
    // Containers by depth: true for an array.
    let mut arrays: Vec<bool> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let mut started = false;
        for (at, c) in line.char_indices() {
            if in_string {
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_string = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => {
                    in_string = true;
                    let in_object = arrays.last() == Some(&false);
                    if in_object && (1..=2).contains(&depth) && !started {
                        let rest = line.get(at.saturating_add(1)..).unwrap_or("");
                        let key = (rest.split_once('"'))
                            .filter(|(_, after)| after.trim_start().starts_with(':'));
                        if let Some((key, _)) = key {
                            found.push(section(index, SectionKind::Key, key, depth));
                            started = true;
                        }
                    }
                }
                '{' | '[' => {
                    let in_array = arrays.last() == Some(&true);
                    if in_array && (1..=2).contains(&depth) && !started {
                        found.push(section(
                            index,
                            SectionKind::Row,
                            &format!("[{}]", found.len()),
                            depth,
                        ));
                        started = true;
                    }
                    arrays.push(c == '[');
                    depth = depth.saturating_add(1);
                }
                '}' | ']' => {
                    arrays.pop();
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    let top = found.iter().filter(|s| s.depth == 1).count();
    if top > 1 {
        found.retain(|s| s.depth == 1);
    }
    name_rows(lines, &mut found);
    found
}

/// Names each list element by a naming key found inside it (`"name": "Team"`).
fn name_rows(lines: &[&str], found: &mut [Section]) {
    let starts: Vec<usize> = found.iter().map(|s| s.line).collect();
    for (at, row) in found.iter_mut().enumerate() {
        if row.kind != SectionKind::Row {
            continue;
        }
        let end = starts
            .get(at.saturating_add(1))
            .copied()
            .unwrap_or(lines.len().saturating_add(1));
        let body = lines
            .get(row.line.saturating_sub(1)..end.saturating_sub(1).max(row.line))
            .unwrap_or(&[]);
        if let Some(name) = body.iter().find_map(|line| naming_value(line)) {
            row.name = name;
        }
    }
}

fn naming_value(line: &str) -> Option<String> {
    NAMING_KEYS.iter().find_map(|key| {
        let quoted = format!("\"{key}\"");
        let rest = line
            .split_once(quoted.as_str())?
            .1
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        let value = rest.strip_prefix('"')?.split('"').next()?;
        Some(value.chars().take(NAME_CHARS).collect())
    })
}

/// YAML: top-level keys and list items; with a single top key, its children too.
pub(crate) fn yaml(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    let mut child_indent: Option<usize> = None;
    let mut in_block = false;
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" {
            continue;
        }
        let indent = line.len().saturating_sub(trimmed.len());
        if indent == 0 {
            in_block = false;
            child_indent = None;
        }
        if in_block && indent > 0 {
            continue;
        }
        let item = trimmed.strip_prefix("- ");
        let key = yaml_key(item.unwrap_or(trimmed));
        let depth = if indent == 0 { 1 } else { 2 };
        if depth == 2 && *child_indent.get_or_insert(indent) != indent {
            continue;
        }
        match (item, key) {
            (Some(_), key) => found.push(section(
                index,
                SectionKind::Row,
                &key.unwrap_or_else(|| format!("[{}]", found.len())),
                depth,
            )),
            (None, Some(key)) => {
                found.push(section(index, SectionKind::Key, &key, depth));
                in_block = trimmed.trim_end().ends_with('|') || trimmed.trim_end().ends_with('>');
            }
            _ => {}
        }
    }
    if found.iter().filter(|s| s.depth == 1).count() > 1 {
        found.retain(|s| s.depth == 1);
    }
    found
}

fn yaml_key(text: &str) -> Option<String> {
    let (key, rest) = text.split_once(':')?;
    let key = key.trim().trim_matches(['"', '\'']);
    let ok = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || " _-./".contains(c));
    (ok && (rest.is_empty() || rest.starts_with(' '))).then(|| key.to_owned())
}

/// TOML: `[table]` and `[[array]]` headers.
pub(crate) fn toml(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(inner) = trimmed.strip_prefix('[') {
            let name = inner
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("");
            if !name.is_empty() && !name.contains(',') {
                let depth = if trimmed.starts_with("[[") { 2 } else { 1 };
                found.push(section(index, SectionKind::Key, name, depth));
            }
        }
    }
    found
}

/// Whether plain text holds email messages: at least one `From:` line at the left edge
/// with a `Subject:` line soon after.
pub(crate) fn looks_like_mail(lines: &[&str]) -> bool {
    lines.iter().enumerate().any(|(index, line)| {
        is_from(line)
            && lines
                .iter()
                .skip(index)
                .take(12)
                .any(|l| l.starts_with("Subject:"))
    })
}

fn is_from(line: &str) -> bool {
    line.starts_with("From:") || (line.starts_with("From ") && line.contains('@'))
}

/// Email: one section per message, named by its subject.
pub(crate) fn messages(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let continues_header = index > 0
            && lines
                .get(index.wrapping_sub(1))
                .is_some_and(|l| l.starts_with("From "));
        if is_from(line) && !continues_header {
            let subject = (lines.iter().skip(index).take(12))
                .find_map(|l| l.strip_prefix("Subject:"))
                .unwrap_or_else(|| line.trim_start_matches("From:"));
            found.push(section(index, SectionKind::Message, subject, 1));
        }
    }
    found
}

/// HTML: `<h1>` to `<h6>` headings and elements with an `id`.
pub(crate) fn html(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let lower = line.trim_start().to_ascii_lowercase();
        let level = lower
            .strip_prefix("<h")
            .and_then(|r| r.chars().next())
            .and_then(|c| c.to_digit(10));
        if let Some(level) = level.filter(|l| (1..=6).contains(l)) {
            let text = strip_tags(line);
            found.push(section(index, SectionKind::Heading, &text, level as usize));
        } else if lower.starts_with("<section") || lower.starts_with("<article") {
            let id = line
                .split_once("id=\"")
                .and_then(|(_, r)| r.split('"').next())
                .unwrap_or("section");
            found.push(section(index, SectionKind::Heading, id, 1));
        }
    }
    found
}

fn strip_tags(line: &str) -> String {
    let mut text = String::new();
    let mut tag = false;
    for c in line.chars() {
        match c {
            '<' => tag = true,
            '>' => tag = false,
            _ if !tag => text.push(c),
            _ => {}
        }
    }
    text.trim().to_owned()
}

/// Plain text: a paragraph starts after a blank line; named by its first words.
pub(crate) fn paragraphs(lines: &[&str]) -> Vec<Section> {
    let mut found = Vec::new();
    let mut blank = true;
    for (index, line) in lines.iter().enumerate() {
        let empty = line.trim().is_empty();
        if blank && !empty {
            let name: Vec<&str> = line.split_whitespace().take(8).collect();
            found.push(section(index, SectionKind::Paragraph, &name.join(" "), 1));
        }
        blank = empty;
    }
    found
}
