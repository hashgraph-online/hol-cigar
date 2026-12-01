//! Names a document declares, for ranking definitions above mentions.
//!
//! Lexical relevance, not a parser or authority assertion. Applications requiring exact syntax
//! should supply AST-aware chunks. The patterns cover the common declaration shapes of Python,
//! Rust, Go, JavaScript/TypeScript, Java, Kotlin, C# and similar languages; a line that matches
//! none of them declares nothing.

use std::collections::BTreeSet;

/// Keywords whose next identifier is the declared name, anywhere in a line's first tokens.
const NAMING_KEYWORDS: &[&str] = &[
    "fn",
    "def",
    "function",
    "class",
    "struct",
    "enum",
    "trait",
    "interface",
    "fun",
    "record",
    "protocol",
];

/// Keywords that name a declaration only when they lead the line (after modifiers), because
/// they are ordinary words in prose and comments.
const LEADING_KEYWORDS: &[&str] = &[
    "type",
    "mod",
    "module",
    "object",
    "namespace",
    "macro_rules",
];

/// Words that may precede a declaration without being part of its name.
const MODIFIERS: &[&str] = &[
    "pub",
    "export",
    "default",
    "declare",
    "public",
    "private",
    "protected",
    "internal",
    "static",
    "async",
    "abstract",
    "override",
    "readonly",
    "final",
    "virtual",
    "sealed",
    "open",
    "data",
    "inline",
    "unsafe",
    "const",
    "extern",
    "partial",
    "get",
    "set",
];

/// Identifiers before `(` that open control flow or calls, not method bodies.
const NOT_METHODS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "match", "return", "else", "do", "try", "with", "new",
    "await", "throw", "yield", "typeof", "sizeof", "super", "this", "function", "foreach", "using",
    "lock", "fixed", "when", "loop", "select", "go", "defer", "assert", "print",
];

pub(crate) fn declarations(text: &str) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    let mut group = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if group {
            group = !trimmed.starts_with(')');
            if group {
                group_member(trimmed, &mut result);
            }
            continue;
        }
        if trimmed.len() == line.len() {
            group = matches!(trimmed.trim_end(), "const (" | "var (");
            top_level_binding(trimmed, &mut result);
        }
        declare_line(trimmed, &mut result);
    }
    result
}

/// A member of a Go `const (` / `var (` group: `ErrShort = errors.New(..)`, `MaxLen int = 8`,
/// or a bare `StateB` continuing an `iota` run.
fn group_member(line: &str, result: &mut BTreeSet<String>) {
    let Some(name) = leading_identifier(line) else {
        return;
    };
    let after = &line[name.len()..];
    if after.is_empty() || after.starts_with([' ', '\t', '=']) {
        insert(result, name);
    }
}

/// A module-level constant or package variable, which callers name as often as functions:
/// `const MAX: usize = 3;`, `pub static NAME: &str`, `var ErrShort = errors.New(..)`,
/// `export const LIMIT = 8`, and Python's `MAX_RETRIES = 3`. Only unindented lines count, so
/// locals inside function bodies stay mentions; `let` bindings never count.
fn top_level_binding(line: &str, result: &mut BTreeSet<String>) {
    let mut rest = line;
    if let Some(after) = rest.strip_prefix("pub(")
        && let Some(close) = after.find(')')
    {
        rest = after[close + 1..].trim_start();
    }
    let mut exported = false;
    for modifier in ["pub", "export", "declare"] {
        if let Some(after) = keyword_rest(rest, modifier) {
            rest = after;
            exported = true;
        }
    }
    for keyword in ["const", "static", "var"] {
        if let Some(after) = keyword_rest(rest, keyword) {
            let after = after.strip_prefix("mut ").unwrap_or(after).trim_start();
            if let Some(name) = leading_identifier(after)
                && name != "_"
                && typed_binding(&after[name.len()..])
                && !C_TYPES.contains(&name)
                && !imports(&after[name.len()..])
                && (exported || keyword == "static" || constant_like(name, &after[name.len()..]))
            {
                insert(result, name);
            }
            return;
        }
    }
    // Python: `NAME = value` or `NAME: Type = value`, upper case only.
    let Some(name) = leading_identifier(line) else {
        return;
    };
    let after = line[name.len()..].trim_start();
    let screaming = name.chars().any(char::is_alphabetic)
        && name
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
    let assigns = after.starts_with('=') && !after.starts_with("==");
    // `NOTE: text` in prose is not an annotation; `NAME: Type = value` is.
    let annotated = after.starts_with(':') && assigned(&after[1..]).is_some();
    if screaming && (annotated || assigns) {
        insert(result, name);
    }
}

/// Type words a C-style `static int f(` or `const char *p` leads with: not names.
const C_TYPES: &[&str] = &[
    "fn", "int", "char", "void", "unsigned", "signed", "long", "short", "double", "float", "bool",
    "struct", "enum", "auto",
];

/// An unexported top-level `const`/`var` counts when it reads as a constant rather than a
/// script step: an upper-case name, a Go sentinel error (`errShort`, `ErrClosed`), or Go's
/// typed form (`const MaxLen int = 8`, `var cache map[string]int`). `const ids = items.map(..)`
/// in a script stays a mention.
fn constant_like(name: &str, after: &str) -> bool {
    let screaming = name.chars().any(char::is_alphabetic)
        && (name.chars()).all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
    let sentinel = ["err", "Err"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(|ch: char| ch.is_ascii_uppercase()))
    });
    let go_typed = after.starts_with(' ') && !after.trim_start().starts_with(['=', ':']);
    screaming || sentinel || go_typed
}

/// `= require("fs")` and `= await import(..)` alias another module; the name is declared there.
fn imports(after: &str) -> bool {
    let value = after
        .split_once('=')
        .map_or("", |(_, value)| value.trim_start());
    let value = value.strip_prefix("await ").unwrap_or(value).trim_start();
    value.starts_with("require(") || value.starts_with("import(")
}

/// What follows a bound name: `: Type`, `= value`, or a Go type with an optional value
/// (`int = 8`, `*Cart`, `map[string]int`), never a call's `(`.
fn typed_binding(after: &str) -> bool {
    if after.starts_with([':', '=']) || after.trim_start().starts_with(['=', ':']) {
        return true;
    }
    let Some(rest) = after.strip_prefix(' ') else {
        return after.trim().is_empty();
    };
    let mut parts = rest.trim().splitn(2, char::is_whitespace);
    let ty = parts.next().unwrap_or("");
    let tail = parts.next().unwrap_or("").trim_start();
    !ty.is_empty() && !ty.contains('(') && (tail.is_empty() || tail.starts_with('='))
}

fn declare_line(line: &str, result: &mut BTreeSet<String>) {
    // A keyword names the identifier that follows it after whitespace, within a line's first
    // eight words. `function (x)` and `class(...)` name nothing.
    let mut words = 0;
    let mut rest = line;
    while words < 8 {
        let Some(start) = rest.find(|ch: char| ch.is_alphanumeric() || ch == '_') else {
            break;
        };
        rest = &rest[start..];
        let word = leading_identifier(rest).unwrap_or(rest);
        rest = &rest[word.len()..];
        words += 1;
        if NAMING_KEYWORDS.contains(&word)
            && rest.starts_with(char::is_whitespace)
            && let Some(name) = leading_identifier(rest.trim_start())
        {
            insert(result, name);
        }
    }
    let rest = skip_modifiers(line);
    if let Some(after) = rest.strip_prefix("func")
        && after.starts_with([' ', '('])
    {
        go_func(after, result);
        return;
    }
    if let Some(after) = keyword_rest(rest, "impl") {
        rust_impl(after, result);
        return;
    }
    for keyword in LEADING_KEYWORDS {
        if let Some(after) = keyword_rest(rest, keyword)
            && let Some(name) = leading_identifier(after)
        {
            insert(result, name);
            return;
        }
    }
    let binding = ["const", "let", "var"]
        .iter()
        .find_map(|keyword| keyword_rest(rest, keyword))
        .unwrap_or(rest);
    if let Some(name) = bound_name(binding) {
        insert(result, name);
        return;
    }
    method(rest, result);
}

fn insert(result: &mut BTreeSet<String>, name: &str) {
    if name
        .chars()
        .next()
        .is_some_and(|ch| ch.is_alphabetic() || ch == '_')
    {
        result.insert(name.to_lowercase());
    }
}

fn skip_modifiers(mut line: &str) -> &str {
    loop {
        // `pub(crate)` and similar visibility groups.
        if let Some(after) = line.strip_prefix("pub(")
            && let Some(close) = after.find(')')
        {
            line = after[close + 1..].trim_start();
            continue;
        }
        let Some(word) = leading_identifier(line) else {
            return line;
        };
        let after = &line[word.len()..];
        if !MODIFIERS.contains(&word) || !after.starts_with(char::is_whitespace) {
            return line;
        }
        // `const name =` is a binding, and `get(` / `set(` are method names; keep both.
        if word == "const" && !after.trim_start().starts_with("fn") {
            return line;
        }
        line = after.trim_start();
    }
}

fn keyword_rest<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let after = line.strip_prefix(keyword)?;
    after
        .starts_with(|ch: char| ch.is_whitespace() || ch == '<' || ch == '!')
        .then(|| after.trim_start_matches(|ch: char| ch.is_whitespace() || ch == '!'))
}

fn leading_identifier(text: &str) -> Option<&str> {
    let end = text
        .find(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '$')
        .unwrap_or(text.len());
    (end > 0).then(|| &text[..end])
}

/// `func Name(`, `func (r *Recv) Name(`, `func Name[T any](`.
fn go_func(after: &str, result: &mut BTreeSet<String>) {
    let mut rest = after.trim_start();
    if rest.starts_with('(') {
        let Some(close) = rest.find(')') else {
            return;
        };
        rest = rest[close + 1..].trim_start();
    }
    if let Some(name) = leading_identifier(rest)
        && rest[name.len()..].trim_start().starts_with(['(', '['])
    {
        insert(result, name);
    }
}

/// `impl Type`, `impl<T> Trait for Type<T>`: both the trait and the type are declared here.
fn rust_impl(after: &str, result: &mut BTreeSet<String>) {
    let mut rest = after;
    if rest.starts_with('<') {
        rest = skip_angle(rest);
    }
    let head = rest.split('{').next().unwrap_or(rest);
    let (trait_part, type_part) = match head.split_once(" for ") {
        Some((trait_part, type_part)) => (Some(trait_part), type_part),
        None => (None, head),
    };
    for part in trait_part.into_iter().chain([type_part]) {
        let part = part
            .trim_start()
            .trim_start_matches(['&', '*'])
            .trim_start();
        let part = part.strip_prefix("dyn ").unwrap_or(part).trim_start();
        let path = part.split(['<', ' ', '(']).next().unwrap_or(part);
        if let Some(name) = path.rsplit("::").next() {
            insert(result, name);
        }
    }
}

fn skip_angle(text: &str) -> &str {
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return text[index + 1..].trim_start();
                }
            }
            _ => {}
        }
    }
    ""
}

/// `name = (args) =>`, `name: function`, `name = async x =>`: a JS/TS binding or object
/// property holding a function.
fn bound_name(rest: &str) -> Option<&str> {
    let name = leading_identifier(rest)?;
    let after = rest[name.len()..].trim_start();
    let value = if let Some(value) = after.strip_prefix(':') {
        // `name: value` (object property) or `name: Type = value` (typed binding).
        if function_value(value) {
            value
        } else {
            assigned(value)?
        }
    } else {
        assigned(after)?
    };
    function_value(value).then_some(name)
}

/// The value after a leading `=` that is not `==` or `=>`, or after the first such `=` in a
/// type annotation.
fn assigned(text: &str) -> Option<&str> {
    let mut previous = None;
    let mut chars = text.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        let next = chars.peek().map(|(_, next)| *next);
        if ch == '='
            && !matches!(next, Some('=' | '>'))
            && !matches!(previous, Some('=' | '!' | '<' | '>'))
        {
            return text.get(index + 1..);
        }
        previous = Some(ch);
    }
    None
}

fn function_value(value: &str) -> bool {
    let value = value.trim_start();
    let value = value
        .strip_prefix("async")
        .filter(|rest| rest.starts_with([' ', '(']))
        .unwrap_or(value)
        .trim_start();
    if value.starts_with("function") {
        return true;
    }
    let after_params = if let Some(params) = value.strip_prefix('(') {
        match params.find(')') {
            Some(close) => &params[close + 1..],
            None => return false,
        }
    } else if let Some(param) = leading_identifier(value) {
        &value[param.len()..]
    } else {
        return false;
    };
    let after_params = after_params.trim_start();
    after_params.starts_with("=>") || after_params.starts_with(':') && after_params.contains("=>")
}

/// A brace-language method or function header: `name(args) {`, `public void name(A a) {`,
/// `async name(): Promise<T> {`. The name is the identifier immediately before the first `(`.
fn method(rest: &str, result: &mut BTreeSet<String>) {
    let line = rest.trim_end();
    if !line.ends_with('{') || line.contains("=>") || line.starts_with(['}', '.', '@', '#', '/']) {
        return;
    }
    let Some(open) = line.find('(') else {
        return;
    };
    let before = line[..open].trim_end();
    if before.contains(['=', '.', ',', '"', '\'', '`', ';', ':']) {
        return;
    }
    let words = before.split_whitespace().collect::<Vec<_>>();
    let Some(name) = words.last().map(|word| word.trim_start_matches(['*', '&'])) else {
        return;
    };
    let name = name.split('<').next().unwrap_or(name);
    if leading_identifier(name) != Some(name) || NOT_METHODS.contains(&name) {
        return;
    }
    // Every word before the name must look like a modifier or a type, so a call with a
    // trailing block (`describe(...) {` in some DSLs) only counts when it stands alone.
    if words
        .split_last()
        .is_some_and(|(_, before)| before.iter().any(|word| NOT_METHODS.contains(word)))
    {
        return;
    }
    let tail = line[open..].trim_end_matches('{').trim_end();
    if tail.ends_with(')') || tail.contains("):") || tail.contains(") ") || tail.contains(")->") {
        insert(result, name);
    }
}

#[cfg(test)]
#[path = "declarations_tests.rs"]
mod tests;
