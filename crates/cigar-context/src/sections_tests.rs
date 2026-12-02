use super::*;
use crate::Document;

fn names(path: &str, text: &str) -> Vec<(usize, String)> {
    sections(path, text)
        .sections
        .into_iter()
        .map(|s| (s.line, s.name))
        .collect()
}

type Case = (&'static str, &'static str, &'static [(usize, &'static str)]);

fn pairs(list: &[(usize, &str)]) -> Vec<(usize, String)> {
    list.iter()
        .map(|(line, name)| (*line, (*name).to_owned()))
        .collect()
}

#[test]
fn markdown_headings_skip_fences_and_front_matter() {
    let text = "---\ntitle: x\n---\n# FAQ\n\n## Returns\nWithin 45 days.\n```\n# not a heading\n```\nShipping\n--------\nFast.\n";
    let found = sections("site/faq.md", text);
    assert_eq!(found.header_lines, 3);
    assert_eq!(
        names("site/faq.md", text),
        pairs(&[(4, "FAQ"), (6, "Returns"), (11, "Shipping")])
    );
}

#[test]
fn csv_rows_are_named_by_their_first_field_and_quoted_newlines_stay_in_one_row() {
    let text =
        "account,region\nBrightwater Foods,East\n\"Oak, Inc\",\"North\nside\"\nPine Labs,West\n";
    let found = sections("crm/accounts.csv", text);
    assert_eq!(found.header_lines, 1);
    assert_eq!(
        names("crm/accounts.csv", text),
        pairs(&[(2, "Brightwater Foods"), (3, "Oak, Inc"), (5, "Pine Labs")])
    );
}

#[test]
fn json_splits_a_lone_top_key_into_named_elements() {
    let text = "{\n  \"plans\": [\n    {\"name\": \"Free\", \"price\": 0},\n    {\n      \"name\": \"Team\",\n      \"price\": 12\n    }\n  ]\n}\n";
    let got = names("plans/2027.json", text);
    assert_eq!(got, pairs(&[(2, "plans"), (3, "Free"), (4, "Team")]));
}

#[test]
fn json_with_several_top_keys_keeps_only_those() {
    let text = "{\n  \"primary\": \"#1F6F5C\",\n  \"nested\": {\"a\": 1,\n    \"b\": 2},\n  \"accent\": \"#F2B134\"\n}\n";
    assert_eq!(
        names("palette.json", text),
        pairs(&[(2, "primary"), (3, "nested"), (5, "accent")])
    );
}

#[test]
fn yaml_and_toml_keys() {
    let yaml = "# plans\nplans:\n  - name: Free\n    price: 0\n  - name: Team\n    price: 12\n";
    assert_eq!(
        names("plans.yaml", yaml),
        pairs(&[(2, "plans"), (3, "name"), (5, "name")])
    );
    let toml = "title = \"x\"\n[package]\nname = \"a\"\n[[bin]]\nname = \"b\"\n";
    assert_eq!(
        names("Cargo.toml", toml),
        pairs(&[(2, "package"), (4, "bin")])
    );
}

#[test]
fn email_threads_split_per_message_named_by_subject() {
    let text = "From: Priya <p@example.invalid>\nSubject: Pilot\n\nHi.\n\nFrom: Tomas <t@example.invalid>\nSubject: Re: Pilot\n\nSure.\n";
    let found = sections("inbox/thread.txt", text);
    assert_eq!(found.format, "email");
    assert_eq!(
        names("inbox/thread.txt", text),
        pairs(&[(1, "Pilot"), (6, "Re: Pilot")])
    );
}

#[test]
fn definitions_across_languages() {
    let cases: [Case; 10] = [
        (
            "a.py",
            "import x\n\nclass Cart:\n    async def total(self):\n        pass\n",
            &[(3, "Cart"), (4, "total")],
        ),
        (
            "a.rs",
            "#[derive(Debug)]\npub(crate) struct Cache {}\nimpl<T: Clone> Store for Cache {\n    pub fn get(&self) {}\n}\n",
            &[(2, "Cache"), (3, "Store for Cache"), (4, "get")],
        ),
        (
            "a.go",
            "package a\nfunc (c *Client) Do() error {\n}\ntype Client struct{}\n",
            &[(2, "Client.Do"), (4, "Client")],
        ),
        (
            "a.ts",
            "export const load = async (id: string) => {\n};\nexport default class Store {\n  save(item: Item): void {\n    if (item) {\n    }\n  }\n}\n",
            &[(1, "load"), (3, "Store"), (4, "save")],
        ),
        (
            "a.rb",
            "module Billing\n  class Invoice\n    def total\n    end\n  end\nend\n",
            &[(1, "Billing"), (2, "Invoice"), (3, "total")],
        ),
        (
            "a.php",
            "<?php\nfinal class Cart {\n  public static function total($x) {\n  }\n}\n",
            &[(2, "Cart"), (3, "total")],
        ),
        (
            "a.ex",
            "defmodule Shop.Cart do\n  def total(cart) do\n  end\n  defp sum(x), do: x\nend\n",
            &[(1, "Shop.Cart"), (2, "total"), (4, "sum")],
        ),
        (
            "a.sql",
            "CREATE TABLE IF NOT EXISTS orders (\n id int\n);\ncreate or replace view totals as select 1;\n",
            &[(1, "table orders"), (4, "view totals")],
        ),
        (
            "a.c",
            "#include <x.h>\nstatic int\nadd(int a, int b)\n{\n  return a + b;\n}\nint main(void) {\n  add(1, 2);\n}\n",
            &[(3, "add"), (7, "main")],
        ),
        (
            "main.tf",
            "resource \"aws_s3_bucket\" \"logs\" {\n}\nvariable \"region\" {}\n",
            &[(1, "aws_s3_bucket\" \"logs"), (3, "region")],
        ),
    ];
    for (path, text, want) in cases {
        assert_eq!(names(path, text), pairs(want), "{path}");
    }
}

#[test]
fn kotlin_swift_and_shell() {
    assert_eq!(
        names(
            "a.kt",
            "data class Point(val x: Int)\nsuspend fun load() {}\n"
        ),
        pairs(&[(1, "Point"), (2, "load")])
    );
    assert_eq!(
        names("a.swift", "public struct Card {\n  func flip() {}\n}\n"),
        pairs(&[(1, "Card"), (2, "flip")])
    );
    assert_eq!(
        names("run.sh", "build() {\n  make\n}\nfunction test {\n}\n"),
        pairs(&[(1, "build"), (4, "test")])
    );
}

#[test]
fn plain_text_splits_into_paragraphs() {
    let text = "Meeting notes\nwith the team.\n\n\nNext steps are\nbelow.\n";
    assert_eq!(
        names("notes.txt", text),
        pairs(&[(1, "Meeting notes"), (5, "Next steps are")])
    );
}

#[test]
fn chunks_follow_sections_and_merge_leading_blank_lines() {
    let text = "\n\n# One\na\n## Two\nb\n";
    let document = Document {
        id: "d".into(),
        source: "s".into(),
        text: text.into(),
        start_line: 1,
    };
    let chunks = document.chunks_by_sections("x.md").unwrap_or_default();
    let starts: Vec<usize> = chunks.iter().map(|c| c.start_line).collect();
    assert_eq!(starts, vec![1, 5]);
}

#[test]
fn many_sections_are_thinned_below_the_chunk_limit() {
    let text: String = std::iter::once("id,v\n".to_owned())
        .chain((0..9000).map(|i| format!("r{i},1\n")))
        .collect();
    let found = sections("big.csv", &text);
    assert!(found.sections.len() <= MAX_SECTIONS);
    assert!(
        found
            .sections
            .windows(2)
            .all(|w| w.first().map(|a| a.line) < w.get(1).map(|b| b.line))
    );
}
