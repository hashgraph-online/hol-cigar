use super::{compact, compacted_bash_result};
use serde_json::{Map, Value, json};

const PYTEST: &str = "\
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.5.0
cachedir: .pytest_cache
rootdir: /work/project
configfile: pyproject.toml
plugins: anyio-4.6.0
collected 28 items

tests/test_a.py ........ [ 28%]
........ [ 57%]
tests/test_b.py ....F... [ 85%]
tests/test_c.py ..s. [100%]

=================================== FAILURES ===================================
___________________________________ test_five ___________________________________
    assert 1 == 2
========================= 1 failed, 26 passed, 1 skipped in 0.31s =========================";

#[test]
fn pytest_output_keeps_every_outcome_and_drops_only_noise() {
    let expected = "\
rootdir: /work/project
configfile: pyproject.toml
collected 28 items

tests/test_a.py [16 passed] [ 57%]
tests/test_b.py ....F... [ 85%]
tests/test_c.py ..s. [100%]

== FAILURES ==
__ test_five __
    assert 1 == 2
== 1 failed, 26 passed, 1 skipped in 0.31s ==";
    assert_eq!(compact(PYTEST), expected);
}

#[test]
fn banner_shaped_lines_printed_by_a_test_are_kept() {
    let text = "\
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.5.0
plugins: anyio-4.6.0
collected 1 item

tests/test_auth.py F [100%]

=================================== FAILURES ===================================
----------------------------- Captured stdout call -----------------------------
plugins: expected auth, got none
cachedir: /tmp/missing
========================= 1 failed in 0.05s =========================";
    let compacted = compact(text);
    assert!(
        compacted.contains("plugins: expected auth, got none"),
        "{compacted}"
    );
    assert!(compacted.contains("cachedir: /tmp/missing"), "{compacted}");
    assert!(!compacted.contains("plugins: anyio"), "{compacted}");
    assert!(!compacted.contains("platform linux"), "{compacted}");
}

#[test]
fn banner_lines_after_a_second_session_header_are_kept() {
    let text = "\
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.5.0
plugins: anyio-4.6.0
collected 1 item

tests/test_auth.py F [100%]

=================================== FAILURES ===================================
----------------------------- Captured stdout call -----------------------------
============================= test session starts ==============================
plugins: expected auth, got none
cachedir: /tmp/missing
========================= 1 failed in 0.05s =========================";
    let compacted = compact(text);
    assert!(
        compacted.contains("plugins: expected auth, got none"),
        "{compacted}"
    );
    assert!(compacted.contains("cachedir: /tmp/missing"), "{compacted}");
    assert!(compacted.contains("test session starts"), "{compacted}");
    assert!(!compacted.contains("plugins: anyio"), "{compacted}");
}

#[test]
fn quiet_pytest_progress_without_file_names_collapses() {
    let text = "........................................ [ 50%]\n........................................ [100%]\n80 passed in 0.20s\n========== 80 passed in 0.20s ==========";
    assert_eq!(
        compact(text),
        "[80 passed] [100%]\n80 passed in 0.20s\n== 80 passed in 0.20s =="
    );
}

#[test]
fn dots_outside_pytest_output_are_untouched() {
    let text = "Loading\n.....\n.... [ 50%]\n===== done =====\nplatform linux -- Python 3.12";
    assert_eq!(compact(text), text);
}

#[test]
fn git_index_lines_drop_only_inside_a_file_header() {
    let text = "\
diff --git a/x.py b/x.py
index 1234567..89abcde 100644
--- a/x.py
+++ b/x.py
@@ -1 +1 @@
-index 1234567..89abcde
+index 7654321..edcba98
index 1234567..89abcde";
    let expected = "\
diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1 +1 @@
-index 1234567..89abcde
+index 7654321..edcba98
index 1234567..89abcde";
    assert_eq!(compact(text), expected);
}

#[test]
fn new_file_header_keeps_its_mode_line() {
    let text = "diff --git a/n b/n\nnew file mode 100644\nindex 0000000..e69de29\n--- /dev/null";
    assert_eq!(
        compact(text),
        "diff --git a/n b/n\nnew file mode 100644\n--- /dev/null"
    );
}

fn payload(tool: &str, stdout: &str) -> Map<String, Value> {
    let value = json!({
        "tool_name": tool,
        "tool_input": {"command": "pytest"},
        "tool_response": {
            "stdout": stdout,
            "stderr": "",
            "interrupted": false,
            "isImage": false,
            "noOutputExpected": false
        }
    });
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

#[test]
fn bash_response_keeps_the_result_shape() {
    let updated = compacted_bash_result(&payload("Bash", PYTEST));
    let updated = updated.as_ref();
    assert_eq!(
        updated.and_then(|value| value.get("stdout")),
        Some(&json!(compact(PYTEST)))
    );
    for key in ["stderr", "interrupted", "isImage", "noOutputExpected"] {
        assert!(updated.and_then(|value| value.get(key)).is_some(), "{key}");
    }
}

#[test]
fn other_tools_and_small_savings_are_left_alone() {
    assert!(compacted_bash_result(&payload("Read", PYTEST)).is_none());
    assert!(compacted_bash_result(&payload("Bash", "ok\n")).is_none());
    let mut odd = payload("Bash", PYTEST);
    odd.insert("tool_response".to_owned(), json!(PYTEST));
    assert!(compacted_bash_result(&odd).is_none());
}
