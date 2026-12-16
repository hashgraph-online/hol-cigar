use super::trim_failure_sources;
use crate::tool_output::compact;

fn lines(text: &str) -> Vec<String> {
    text.split('\n').map(str::to_owned).collect()
}

const LONG_FAILURE: &str = "\
============================= test session starts ==============================
collected 3 items

tests/test_curried.py .F.                                                [100%]

=================================== FAILURES ===================================
____________________________ test_curried_namespace ____________________________

    def test_curried_namespace():
        exceptions = import_module('toolz.curried.exceptions')
        namespace = {}

        def should_curry(func):
            return callable(func)

        namespace = toolz.valfilter(callable, namespace)
        if namespace != curried_namespace:
            missing = set(namespace) - set(curried_namespace)
            if missing:
>               raise AssertionError('missing: %s' % missing)
E               AssertionError: missing: {'pipeline'}

tests/test_curried.py:97: AssertionError
=========================== short test summary info ============================
FAILED tests/test_curried.py::test_curried_namespace - AssertionError: missing
========================= 1 failed, 2 passed in 0.31s ==========================";

#[test]
fn long_traceback_keeps_def_failing_lines_and_location() {
    let compacted = compact(LONG_FAILURE);
    let expected_entry = "\
    def test_curried_namespace():
    [... 7 source lines; the file and line are named below]
        if namespace != curried_namespace:
            missing = set(namespace) - set(curried_namespace)
            if missing:
>               raise AssertionError('missing: %s' % missing)
E               AssertionError: missing: {'pipeline'}

tests/test_curried.py:97: AssertionError";
    assert!(compacted.contains(expected_entry), "{compacted}");
    assert!(compacted.contains("FAILED tests/test_curried.py::test_curried_namespace"));
    assert!(!compacted.contains("def should_curry"));
}

#[test]
fn short_entries_and_lines_outside_failures_are_untouched() {
    let text = "\
== FAILURES ==
__ test_small __

    def test_small():
        value = 1
>       assert value == 2
E       assert 1 == 2

tests/test_small.py:3: AssertionError
== 1 failed in 0.01s ==
    indented output
    after the summary
    is kept
    as printed
>   even before an arrow";
    assert_eq!(trim_failure_sources(lines(text)), lines(text));
}

#[test]
fn library_frame_without_def_keeps_its_last_lines() {
    let mut text = String::from("== ERRORS ==\n__ ERROR collecting tests/test_x.py __\n");
    for line in 0..12 {
        text.push_str(&format!("        step_{line}()\n"));
    }
    text.push_str(">       raise child_exception_type(errno_num, err_msg)\nE   OSError: boom\n");
    let trimmed = trim_failure_sources(lines(&text)).join("\n");
    assert!(
        trimmed.contains(
            "    [... 9 source lines; the file and line are named below]\n        step_9()"
        )
    );
    assert!(trimmed.contains("        step_11()\n>       raise child_exception_type"));
    assert!(!trimmed.contains("step_8()"));
}

#[test]
fn continuation_lines_after_the_arrow_are_kept() {
    let mut text = String::from("== FAILURES ==\n__ test_wrapped __\n\n    def test_wrapped():\n");
    for line in 0..6 {
        text.push_str(&format!("        prepare_{line}()\n"));
    }
    text.push_str(">       assert compute(\n            1,\n            2,\n        ) == 4\nE       assert 3 == 4\n");
    let trimmed = trim_failure_sources(lines(&text)).join("\n");
    assert!(trimmed.contains(">       assert compute(\n            1,\n            2,\n        ) == 4\nE       assert 3 == 4"));
    assert!(trimmed.contains("    [... 3 source lines; the file and line are named below]"));
}

#[test]
fn output_without_a_pytest_marker_is_never_trimmed() {
    let text = "== FAILURES ==\n    a\n    b\n    c\n    d\n    e\n    f\n> arrow";
    assert_eq!(compact(text), text);
}

#[test]
fn captured_output_after_the_traceback_is_never_trimmed() {
    let mut text = String::from(
        "== FAILURES ==\n__ test_prints __\n\n    def test_prints():\n>       assert False\nE       assert False\n\ntests/test_p.py:2: AssertionError\n",
    );
    text.push_str(
        "----------------------------- Captured stdout call -----------------------------\n",
    );
    for line in 0..8 {
        text.push_str(&format!("    printed_{line}\n"));
    }
    text.push_str("> printed arrow\n== short test summary info ==\n");
    assert_eq!(trim_failure_sources(lines(&text)), lines(&text));
}

#[test]
fn captured_output_is_kept_after_compact_shortens_its_header() {
    let mut text = String::from(
        "============================= test session starts ==============================\n== FAILURES ==\n__ test_prints __\n\n    def test_prints():\n>       assert False\nE       assert False\n\ntests/test_p.py:2: AssertionError\n",
    );
    text.push_str(
        "----------------------------- Captured stdout call -----------------------------\n",
    );
    text.push_str("    def demo():\n");
    for line in 0..12 {
        text.push_str(&format!("        prepare_{line}()\n"));
    }
    text.push_str(">       literal diagnostic\n== short test summary info ==\n");
    text.push_str("========================= 1 failed in 0.02s =========================\n");
    let compacted = compact(&text);
    assert!(compacted.contains("-- Captured stdout call --"));
    for line in 0..12 {
        assert!(compacted.contains(&format!("        prepare_{line}()\n")));
    }
    assert!(!compacted.contains("source lines;"));
}
