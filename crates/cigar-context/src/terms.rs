//! Search terms for documents and queries.
//!
//! Prompts are prose ("parsing cookies", "increments the patch") while code uses base forms
//! (`parse`, `cookie`, `IncPatch`). Each word therefore also indexes under a light stem, and
//! identifier parts split at case changes, including acronym boundaries (`HTTPServer` holds
//! `http` and `server`). Stems are added beside the word, never instead of it, so an exact
//! match still counts more than a match on the stem alone.

use std::collections::BTreeMap;

/// Term counts for `text`. With `stems`, each word also counts under its stem when that
/// differs from the word.
pub(crate) fn counts(text: &str, stems: bool) -> BTreeMap<String, usize> {
    let mut terms = BTreeMap::new();
    // Keep complete technical identifiers as well as their searchable components. Splitting
    // resolve_reference_tokenizer_target into only common words destroys its strongest signal.
    for token in text.split(|ch: char| !ch.is_alphanumeric() && ch != '_') {
        // `loadUser`, and `HTTPServer` whose parts split at the acronym's end.
        let camel = split_case(token).contains(' ');
        if token.len() >= 2 && (token.contains('_') || camel) {
            *terms.entry(token.to_lowercase()).or_default() += 1;
        }
    }
    for word in split_case(text).split(|ch: char| !ch.is_alphanumeric()) {
        if word.len() < 2 {
            continue;
        }
        let word = word.to_lowercase();
        if stems && let Some(stem) = stem(&word) {
            *terms.entry(stem).or_default() += 1;
        }
        *terms.entry(word).or_default() += 1;
    }
    terms
}

/// `text` with a space at each case boundary: `parseURL` → `parse URL`, `HTTPServer` →
/// `HTTP Server`.
fn split_case(text: &str) -> String {
    let chars = text.chars().collect::<Vec<_>>();
    let mut split = String::with_capacity(text.len() + 8);
    for (index, &ch) in chars.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|before| chars.get(before));
        if let Some(previous) = previous
            && ch.is_uppercase()
        {
            // A plural acronym (`URLs`, `IDs`) stays whole.
            let plural = chars.get(index + 1) == Some(&'s')
                && chars
                    .get(index + 2)
                    .is_none_or(|after| !after.is_alphanumeric());
            let next_lower =
                !plural && chars.get(index + 1).is_some_and(|next| next.is_lowercase());
            if previous.is_lowercase() || previous.is_uppercase() && next_lower {
                split.push(' ');
            }
        }
        split.push(ch);
    }
    split
}

/// A conservative English stem, only for ASCII words of five letters or more, or `None` when
/// the word is its own stem. Inflected and base forms meet on one key: `parse`, `parses`,
/// `parsed`, `parsing` → `pars`; `cookie`, `cookies` → `cooki`; `running`, `run` → `run`.
pub(crate) fn stem(word: &str) -> Option<String> {
    if word.len() < 4 || !word.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return None;
    }
    let mut stem = word;
    for suffix in ["ing", "ed"] {
        if let Some(rest) = stem.strip_suffix(suffix)
            && rest.len() >= 3
            && rest.bytes().any(is_vowel)
            // `speed`, `need`: the `e` before `-ed` is part of the word.
            && !(suffix == "ed" && rest.ends_with('e'))
        {
            stem = rest;
            break;
        }
    }
    if stem == word {
        if let Some(rest) = stem.strip_suffix("ies").filter(|rest| rest.len() >= 3) {
            // `entries` → `entri`, matching `entry` → `entri` below.
            return Some(format!("{rest}i"));
        } else if let Some(rest) = stem.strip_suffix("es").filter(|rest| {
            rest.len() >= 3
                && (rest.ends_with(['s', 'x', 'z']) || rest.ends_with("ch") || rest.ends_with("sh"))
        }) {
            stem = rest;
        } else if let Some(rest) = stem.strip_suffix('s')
            && rest.len() >= 3
            && !rest.ends_with(['s', 'u', 'i'])
        {
            stem = rest;
        }
    }
    let mut stem = stem.to_string();
    // A doubled final consonant left by `-ing`/`-ed` (`mapping`, `stopped`).
    if let [.., before, last] = stem.as_bytes()
        && stem.len() >= 4
        && stem.len() < word.len()
        && before == last
        && !is_vowel(*last)
        && !matches!(last, b'l' | b's' | b'z')
    {
        stem.pop();
    }
    if stem.len() >= 4 {
        if stem.ends_with('e') {
            stem.pop();
        } else if stem.ends_with('y') {
            stem.pop();
            stem.push('i');
        }
    }
    (stem != word).then_some(stem)
}

fn is_vowel(byte: u8) -> bool {
    matches!(byte, b'a' | b'e' | b'i' | b'o' | b'u' | b'y')
}

#[cfg(test)]
#[path = "terms_tests.rs"]
mod tests;
