//! Where the units a reader looks for begin in a document, and what each is called.
//!
//! Code splits into definitions (functions, types, modules) in the languages below;
//! prose and data split into Markdown headings, CSV rows, JSON, YAML and TOML keys,
//! email messages and plain paragraphs (see `sections_prose`). The result feeds
//! [`Document::chunks_at_lines`](crate::Document::chunks_at_lines), so an excerpt is one
//! whole unit instead of a fixed run of lines. Detection is by file name and line shape
//! only: nothing is parsed or executed, and a line that only looks like a definition
//! just starts one more section.

use serde::{Deserialize, Serialize};

/// At most this many sections are returned; [`crate::Document::chunks_at_lines`]
/// takes fewer than 4096 starts.
pub const MAX_SECTIONS: usize = 4000;
const MAX_NAME_CHARS: usize = 80;

/// What a section holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionKind {
    /// A function, type, module or other named code definition.
    Definition,
    /// A Markdown or HTML heading and the text under it.
    Heading,
    /// A CSV or TSV row, or an element of a data list.
    Row,
    /// A key in JSON, YAML or TOML data.
    Key,
    /// One email message.
    Message,
    /// A plain-text paragraph.
    Paragraph,
}

/// One unit: the one-based line it starts on, its kind, its name and how deep it sits
/// (indentation for code, heading level for Markdown, nesting for data).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    /// One-based line the section starts on.
    pub line: usize,
    /// What the section holds.
    pub kind: SectionKind,
    /// Its name: a definition's name, a heading's text, a row's first field.
    pub name: String,
    /// Indentation for code, heading level for Markdown, nesting for data.
    pub depth: usize,
}

/// A document's sections. `header_lines` leading lines (a CSV header, Markdown front
/// matter) belong with every section: show them above any excerpt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sections {
    /// The format the file was read as (`markdown`, `csv`, `python`, ...).
    pub format: String,
    /// Leading lines that belong with every section.
    pub header_lines: usize,
    /// Section starts, in line order.
    pub sections: Vec<Section>,
}

/// Sections of `text`, read as the kind of file `path` names.
pub fn sections(path: &str, text: &str) -> Sections {
    let lines: Vec<&str> = text.lines().collect();
    let ext = extension(path);
    let (format, header_lines, mut found) = match ext.as_str() {
        "md" | "mdx" | "markdown" => {
            let (header, found) = crate::sections_prose::markdown(&lines);
            ("markdown", header, found)
        }
        "csv" => ("csv", 1, crate::sections_prose::rows(&lines, ',')),
        "tsv" => ("tsv", 1, crate::sections_prose::rows(&lines, '\t')),
        "json" => ("json", 0, crate::sections_prose::json(&lines)),
        "yaml" | "yml" => ("yaml", 0, crate::sections_prose::yaml(&lines)),
        "toml" => ("toml", 0, crate::sections_prose::toml(&lines)),
        "eml" | "mbox" => ("email", 0, crate::sections_prose::messages(&lines)),
        "html" | "htm" => ("html", 0, crate::sections_prose::html(&lines)),
        "txt" | "text" | "" if crate::sections_prose::looks_like_mail(&lines) => {
            ("email", 0, crate::sections_prose::messages(&lines))
        }
        "txt" | "text" | "rst" | "adoc" => ("text", 0, crate::sections_prose::paragraphs(&lines)),
        _ => match language(&ext, path) {
            Some(lang) => (lang.name, 0, definitions(&lines, lang)),
            None => ("text", 0, crate::sections_prose::paragraphs(&lines)),
        },
    };
    found.retain(|section| section.line > header_lines);
    found.dedup_by_key(|section| section.line);
    if found.len() > MAX_SECTIONS {
        let shallowest = found.iter().map(|s| s.depth).min().unwrap_or(0);
        found.retain(|section| section.depth == shallowest);
        let step = found.len().div_ceil(MAX_SECTIONS);
        found = found.into_iter().step_by(step.max(1)).collect();
    }
    Sections {
        format: format.to_owned(),
        header_lines,
        sections: found,
    }
}

fn extension(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// How one programming language opens a definition.
#[derive(Clone, Copy)]
pub(crate) struct Lang {
    name: &'static str,
    /// Words that open a definition, after any modifiers, followed by its name.
    definers: &'static [&'static str],
    /// A method or function with no keyword: `name(params) {` (C family, Java, C#).
    bare_calls: bool,
    /// Keywords are matched without case (SQL).
    any_case: bool,
}

const MODIFIERS: [&str; 24] = [
    "pub",
    "pub(crate)",
    "pub(super)",
    "export",
    "default",
    "async",
    "static",
    "public",
    "private",
    "protected",
    "internal",
    "abstract",
    "final",
    "override",
    "open",
    "unsafe",
    "extern",
    "inline",
    "virtual",
    "sealed",
    "data",
    "suspend",
    "declare",
    "local",
];

fn language(ext: &str, path: &str) -> Option<Lang> {
    let lang = |name, definers, bare_calls| {
        Some(Lang {
            name,
            definers,
            bare_calls,
            any_case: false,
        })
    };
    match ext {
        "py" | "pyi" => lang("python", &["def ", "class "], false),
        "rs" => lang(
            "rust",
            &[
                "fn ",
                "struct ",
                "enum ",
                "trait ",
                "impl",
                "mod ",
                "macro_rules! ",
                "type ",
                "union ",
            ],
            false,
        ),
        "go" => lang("go", &["func ", "type "], false),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => lang(
            "javascript",
            &[
                "function ",
                "function* ",
                "class ",
                "interface ",
                "type ",
                "enum ",
                "namespace ",
            ],
            true,
        ),
        "java" | "cs" => lang(
            "java",
            &["class ", "interface ", "enum ", "record ", "struct "],
            true,
        ),
        "kt" | "kts" => lang(
            "kotlin",
            &["fun ", "class ", "interface ", "object ", "enum class "],
            false,
        ),
        "scala" | "sc" => lang(
            "scala",
            &["def ", "class ", "object ", "trait ", "case class "],
            false,
        ),
        "swift" => lang(
            "swift",
            &[
                "func ",
                "class ",
                "struct ",
                "enum ",
                "protocol ",
                "extension ",
            ],
            false,
        ),
        "rb" | "rake" => lang("ruby", &["def ", "class ", "module "], false),
        "php" => lang(
            "php",
            &["function ", "class ", "interface ", "trait ", "enum "],
            false,
        ),
        "ex" | "exs" => lang(
            "elixir",
            &[
                "defmodule ",
                "defp ",
                "def ",
                "defmacro ",
                "defimpl ",
                "defprotocol ",
            ],
            false,
        ),
        "lua" => lang("lua", &["function "], false),
        "dart" => lang("dart", &["class ", "mixin ", "extension ", "enum "], true),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "m" | "mm" => lang(
            "c",
            &["struct ", "class ", "namespace ", "enum ", "union "],
            true,
        ),
        "sh" | "bash" | "zsh" => lang("shell", &["function "], false),
        "tf" | "hcl" => lang(
            "hcl",
            &[
                "resource ",
                "module ",
                "variable ",
                "output ",
                "data ",
                "provider ",
                "locals",
            ],
            false,
        ),
        "sql" => Some(Lang {
            name: "sql",
            definers: &["create "],
            bare_calls: false,
            any_case: true,
        }),
        _ if path.ends_with("Makefile") || path.ends_with("Dockerfile") => None,
        _ => None,
    }
}

/// Definition starts in a code file, by its language's keywords.
fn definitions(lines: &[&str], lang: Lang) -> Vec<Section> {
    let mut found = Vec::new();
    let mut in_block_comment = false;
    for (index, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim_start();
        if in_block_comment {
            in_block_comment = !trimmed.contains("*/");
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }
        if trimmed.starts_with("//") || (trimmed.starts_with('#') && lang.name != "c") {
            continue;
        }
        let depth = raw.len().saturating_sub(trimmed.len());
        let name = keyword_name(trimmed, lang)
            .or_else(|| {
                (lang.name == "shell")
                    .then(|| shell_function(trimmed))
                    .flatten()
            })
            .or_else(|| {
                (lang.name == "javascript")
                    .then(|| arrow_function(trimmed))
                    .flatten()
            })
            .or_else(|| {
                lang.bare_calls
                    .then(|| bare_call(trimmed, lines.get(index + 1)))
                    .flatten()
            });
        if let Some(name) = name {
            found.push(Section {
                line: index + 1,
                kind: SectionKind::Definition,
                name,
                depth,
            });
        }
    }
    found
}

fn strip_modifiers(mut line: &str) -> &str {
    loop {
        let Some(word) = MODIFIERS.iter().find(|word| {
            line.strip_prefix(**word)
                .is_some_and(|rest| rest.starts_with(' '))
        }) else {
            return line;
        };
        line = line.get(word.len()..).unwrap_or("").trim_start();
    }
}

fn keyword_name(line: &str, lang: Lang) -> Option<String> {
    let line = strip_modifiers(line);
    let lowered;
    let probe = if lang.any_case {
        lowered = line.to_ascii_lowercase();
        lowered.as_str()
    } else {
        line
    };
    let definer = lang
        .definers
        .iter()
        .find(|definer| probe.starts_with(**definer))?;
    let rest = line.get(definer.len()..)?.trim_start();
    if lang.name == "sql" {
        return sql_name(rest);
    }
    if *definer == "impl" {
        // `impl<T> Trait for Type {` and `impl Type {`; not `implements` or `important`.
        let rest = rest
            .strip_prefix('<')
            .map_or(Some(rest), |_| rest.split_once('>').map(|(_, r)| r))?;
        if !(rest.starts_with(' ') || line.get(4..5) == Some("<")) {
            return None;
        }
        return name_until(rest.trim_start(), &['{', '\n']);
    }
    if *definer == "locals" {
        return Some("locals".into());
    }
    if lang.name == "hcl" {
        return name_until(rest, &['{', '=']);
    }
    // A Go method's receiver comes first: `func (c *Client) Do()` is `Client.Do`.
    if let Some(receiver) = rest.strip_prefix('(') {
        let (inside, after) = receiver.split_once(')')?;
        let owner = inside.split_whitespace().last()?.trim_start_matches('*');
        let method = name_until(after.trim_start(), &['(', '[', ' '])?;
        return Some(format!("{owner}.{method}"));
    }
    name_until(rest, &['(', '{', '<', ':', '=', '[', ';', ' '])
}

fn sql_name(rest: &str) -> Option<String> {
    let mut words = rest.split_whitespace().peekable();
    if words.peek().is_some_and(|w| w.eq_ignore_ascii_case("or")) {
        words.next();
        words.next();
    }
    let kind = words.next()?.to_ascii_lowercase();
    if ![
        "table",
        "view",
        "function",
        "procedure",
        "index",
        "trigger",
        "type",
        "materialized",
    ]
    .contains(&kind.as_str())
    {
        return None;
    }
    let name = words.find(|w| {
        !["if", "not", "exists", "view", "unique"].contains(&w.to_ascii_lowercase().as_str())
    })?;
    Some(format!("{kind} {}", name.trim_end_matches(['(', ';'])))
}

fn name_until(rest: &str, stops: &[char]) -> Option<String> {
    let name: String = rest
        .chars()
        .take_while(|c| !stops.contains(c))
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim().trim_matches('"').trim();
    (!name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$' || c == '"'))
    .then(|| name.to_owned())
}

fn shell_function(line: &str) -> Option<String> {
    let (name, rest) = line.split_once("()")?;
    let name = name.trim();
    (rest.trim_start().starts_with('{') && is_identifier(name)).then(|| name.to_owned())
}

/// `const name = (args) =>` and `const name = function`, the usual JavaScript functions.
fn arrow_function(line: &str) -> Option<String> {
    let line = strip_modifiers(line);
    let rest = ["const ", "let ", "var "]
        .iter()
        .find_map(|w| line.strip_prefix(*w))?;
    let (name, value) = rest.split_once('=')?;
    let name = name.split(':').next()?.trim();
    let value = value.trim_start();
    let value = value.strip_prefix("async ").unwrap_or(value);
    (is_identifier(name)
        && (value.starts_with("function")
            || (value.contains("=>")
                && value.starts_with(|c: char| c == '(' || c == '_' || c.is_ascii_alphabetic()))))
    .then(|| name.to_owned())
}

/// A method or function named with no keyword: `Type name(params) {` or the brace on the
/// next line. Control flow (`if (x) {`) and calls ending in `;` are not definitions.
fn bare_call(line: &str, next: Option<&&str>) -> Option<String> {
    const CONTROL: [&str; 12] = [
        "if", "for", "while", "switch", "catch", "return", "else", "do", "new", "sizeof",
        "foreach", "using",
    ];
    let (head, _) = line.split_once('(')?;
    let ends_open = line.trim_end().ends_with('{') || next.is_some_and(|n| n.trim() == "{");
    if !ends_open
        || line.contains(';')
        || (line.contains('=') && !line.contains("=>"))
        || head.contains(['.', '!', '"', '\''])
    {
        return None;
    }
    let name = head
        .split_whitespace()
        .last()?
        .trim_start_matches(['*', '&']);
    let name = name.rsplit("::").next().unwrap_or(name);
    (is_identifier(name) && !CONTROL.contains(&name)).then(|| name.to_owned())
}

fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

#[cfg(test)]
#[path = "sections_tests.rs"]
mod tests;
