use super::{HEAD_LINES, outlined_read_result};
use serde_json::{Map, Value, json};

fn python_module(functions: usize) -> String {
    let mut text = String::from("\"\"\"A module.\"\"\"\nimport os\n");
    for index in 0..functions {
        text.push_str(&format!(
            "\n\ndef function_{index}(value):\n    \"\"\"Return the value plus {index}.\"\"\"\n"
        ));
        for line in 0..8 {
            text.push_str(&format!(
                "    value = value + {line}  # step {line} of the work\n"
            ));
        }
        text.push_str("    return value\n");
    }
    text
}

fn read_payload(path: &str, content: &str, input: Value) -> Map<String, Value> {
    let lines = content.split('\n').count();
    let value = json!({
        "tool_name": "Read",
        "tool_input": input,
        "tool_response": {
            "type": "text",
            "file": {
                "filePath": path,
                "content": content,
                "numLines": lines,
                "startLine": 1,
                "totalLines": lines
            }
        }
    });
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// The 1-based line number of the first line equal to `wanted`.
fn line_number(text: &str, wanted: &str) -> Option<usize> {
    text.split('\n')
        .position(|line| line == wanted)
        .map(|index| index + 1)
}

fn file_field<'a>(updated: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a Value> {
    updated
        .and_then(|value| value.get("file"))
        .and_then(Value::as_object)
        .and_then(|file| file.get(key))
}

#[test]
fn a_whole_large_module_keeps_its_head_and_lists_the_rest() {
    let content = python_module(120);
    let payload = read_payload(
        "/w/pkg/core.py",
        &content,
        json!({"file_path": "/w/pkg/core.py"}),
    );
    let result = outlined_read_result(&payload);
    let updated = result.as_ref().map(|(updated, _)| updated);
    let note = result.as_ref().map_or("", |(_, note)| note.as_str());
    let expected: Vec<&str> = content.split('\n').take(HEAD_LINES).collect();
    let head = expected.join("\n") + "\n";
    assert_eq!(file_field(updated, "content"), Some(&json!(head)));
    assert_eq!(file_field(updated, "numLines"), Some(&json!(HEAD_LINES)));
    assert_eq!(
        file_field(updated, "totalLines"),
        Some(&json!(content.split('\n').count()))
    );
    assert_eq!(
        updated.and_then(|value| value.get("type")),
        Some(&json!("text"))
    );
    // The last function is named with the line it is on in the real file.
    let last = line_number(&content, "def function_119(value):");
    assert!(last.is_some());
    let entry = format!("{}: def function_119(value):", last.unwrap_or_default());
    assert!(note.contains(&entry), "{note}");
    assert!(note.contains("offset and limit"));
    assert!(head.len() + note.len() < content.len() / 2);
}

#[test]
fn a_read_that_asked_for_a_range_is_left_alone() {
    let content = python_module(120);
    for input in [
        json!({"file_path": "/w/a.py", "offset": 10}),
        json!({"file_path": "/w/a.py", "limit": 2000}),
    ] {
        assert!(outlined_read_result(&read_payload("/w/a.py", &content, input)).is_none());
    }
    let whole = read_payload(
        "/w/a.py",
        &content,
        json!({"file_path": "/w/a.py", "offset": null}),
    );
    assert!(outlined_read_result(&whole).is_some());
}

#[test]
fn small_files_and_files_without_an_outline_are_left_alone() {
    let small = python_module(5);
    assert!(small.len() < 16 * 1024);
    let input = json!({"file_path": "/w/a.py"});
    assert!(outlined_read_result(&read_payload("/w/a.py", &small, input)).is_none());
    let data = "{\"key\": \"value\"},\n".repeat(2000);
    let input = json!({"file_path": "/w/a.json"});
    assert!(outlined_read_result(&read_payload("/w/a.json", &data, input)).is_none());
}

#[test]
fn other_tools_and_shapes_are_left_alone() {
    let content = python_module(120);
    let input = json!({"file_path": "/w/a.py"});
    let mut bash = read_payload("/w/a.py", &content, input.clone());
    bash.insert("tool_name".to_owned(), json!("Bash"));
    assert!(outlined_read_result(&bash).is_none());
    let later_file = json!({
        "type": "text",
        "file": {"filePath": "/w/a.py", "content": content, "numLines": 9, "startLine": 5, "totalLines": 9}
    });
    let mut later = read_payload("/w/a.py", &content, input.clone());
    later.insert("tool_response".to_owned(), later_file);
    assert!(outlined_read_result(&later).is_none());
    let mut image = read_payload("/w/a.py", &content, input);
    image.insert(
        "tool_response".to_owned(),
        json!({"type": "image", "file": {"base64": "", "type": "image/png"}}),
    );
    assert!(outlined_read_result(&image).is_none());
}

#[test]
fn a_changelog_is_outlined_by_its_headings() {
    let mut text = String::from("Changelog\n=========\n\n");
    for version in (1..120).rev() {
        text.push_str(&format!("{version}.0.0\n-------\n\n"));
        for line in 0..6 {
            text.push_str(&format!("* Change {line} shipped in release {version}.\n"));
        }
        text.push('\n');
    }
    let payload = read_payload(
        "/w/docs/versions.rst",
        &text,
        json!({"file_path": "/w/docs/versions.rst"}),
    );
    let result = outlined_read_result(&payload);
    let note = result.as_ref().map_or("", |(_, note)| note.as_str());
    let line = line_number(&text, "1.0.0");
    assert!(line.is_some());
    assert!(
        note.contains(&format!("{}: 1.0.0\n", line.unwrap_or_default())),
        "{note}"
    );
    assert!(!note.contains("* Change"));
}
