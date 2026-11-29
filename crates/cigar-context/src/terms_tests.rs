use super::{counts, stem};

fn stems(words: &[&str]) -> Vec<String> {
    words
        .iter()
        .map(|word| stem(word).unwrap_or_else(|| (*word).to_string()))
        .collect()
}

#[test]
fn inflected_and_base_forms_share_a_stem() {
    for family in [
        &["parse", "parses", "parsed", "parsing"][..],
        &["cookie", "cookies"],
        &["entry", "entries"],
        &["increment", "increments", "incremented", "incrementing"],
        &["value", "values"],
        &["class", "classes"],
        &["cache", "caches", "cached", "caching"],
        &["run", "running"],
        &["map", "mapping", "mapped"],
    ] {
        let found = stems(family);
        assert!(
            found.windows(2).all(|pair| pair.first() == pair.last()),
            "{family:?} → {found:?}"
        );
    }
}

#[test]
fn short_and_already_base_words_are_left_alone() {
    for word in [
        "string", "status", "this", "speed", "need", "is", "go", "class", "add",
    ] {
        assert_eq!(stem(word), None, "{word}");
    }
    // Identifiers with digits or underscores are not English words.
    assert_eq!(stem("utf8"), None);
    assert_eq!(stem("max_depth"), None);
}

#[test]
fn acronyms_split_at_their_boundary() {
    let terms = counts("HTTPServer IPNet parseURL", false);
    for term in [
        "http",
        "server",
        "ip",
        "net",
        "parse",
        "url",
        "httpserver",
        "ipnet",
        "parseurl",
    ] {
        assert!(terms.contains_key(term), "{term} missing from {terms:?}");
    }
    // A plural acronym stays one word.
    let plural = counts("Returns all URLs and IDs.", false);
    assert!(
        plural.contains_key("urls") && plural.contains_key("ids"),
        "{plural:?}"
    );
    assert!(
        !plural.contains_key("ur") && !plural.contains_key("ls"),
        "{plural:?}"
    );
}

#[test]
fn stems_are_added_beside_the_word() {
    let terms = counts("parsing cookies", true);
    for term in ["parsing", "pars", "cookies", "cooki"] {
        assert!(terms.contains_key(term), "{term} missing from {terms:?}");
    }
    let plain = counts("parsing cookies", false);
    assert!(!plain.contains_key("pars") && plain.contains_key("parsing"));
}

#[test]
fn snake_and_camel_identifiers_still_index_whole() {
    let terms = counts("resolve_reference_target loadUser", true);
    for term in [
        "resolve_reference_target",
        "loaduser",
        "resolve",
        "reference",
        "target",
        "load",
        "user",
    ] {
        assert!(terms.contains_key(term), "{term} missing from {terms:?}");
    }
}
