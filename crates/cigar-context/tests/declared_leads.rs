//! A match brings the definitions it uses from other documents, with no
//! edges from the caller, so a helper the prompt never names still arrives.

use hol_cigar::{
    ContextGraph, ContextRequest, ContextSnapshot, Document, GraphLimits, Utf8ByteCounter,
};
use std::error::Error;

fn picked(
    documents: &[(&str, &str)],
    query: &str,
    graph_depth: usize,
) -> Result<Vec<String>, Box<dyn Error>> {
    let mut graph = ContextGraph::new("leads", GraphLimits::default())?;
    for (id, text) in documents {
        graph.upsert(Document::new(*id, format!("src/{id}"), *text))?;
    }
    let snapshot: ContextSnapshot = graph.compile(
        &ContextRequest {
            query: query.into(),
            max_tokens: 8192,
            max_blocks: 4,
            graph_depth,
            ..ContextRequest::default()
        },
        &Utf8ByteCounter,
    )?;
    let mut ids = snapshot
        .blocks()
        .iter()
        .flat_map(|block| block.citations.iter().map(|c| c.node_id.clone()))
        .collect::<Vec<_>>();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

const HANDLER: (&str, &str) = (
    "handler.go",
    "// The handler rejects valid requests with a 400.\n\
     func Handle(w http.ResponseWriter, r *http.Request) {\n\
     \tcart, err := loadCart(r.URL.Query().Get(\"cart\"))\n\
     \tif err != nil {\n\t\tw.WriteHeader(400)\n\t}\n}\n",
);
const CART: (&str, &str) = (
    "cart.go",
    "func loadCart(raw string) (Cart, error) {\n\
     \tif len(raw) < 8 {\n\t\treturn Cart{}, errShort\n\t}\n\
     \treturn Cart{raw}, nil\n}\n",
);
const UNRELATED: (&str, &str) = (
    "metrics.go",
    "func recordLatency(d time.Duration) {\n\tlatency.Observe(d.Seconds())\n}\n",
);
const QUERY: &str = "why does the handler reject valid requests";

#[test]
fn a_go_match_brings_the_helper_it_calls() -> Result<(), Box<dyn Error>> {
    let ids = picked(&[HANDLER, CART, UNRELATED], QUERY, 2)?;
    assert_eq!(ids, ["cart.go", "handler.go"]);
    Ok(())
}

#[test]
fn a_rust_match_brings_the_helper_it_calls() -> Result<(), Box<dyn Error>> {
    let ids = picked(
        &[
            (
                "range.rs",
                "/// Parsing a caret range drops the patch bound.\n\
                 pub fn caret_range(input: &str) -> Range {\n\
                 \tlet version = split_version(input);\n\tRange::new(version)\n}\n",
            ),
            (
                "version.rs",
                "pub(crate) fn split_version(text: &str) -> Version {\n\
                 \ttext.trim_start_matches('^').parse().unwrap()\n}\n",
            ),
        ],
        "caret range drops the patch bound",
        2,
    )?;
    assert_eq!(ids, ["range.rs", "version.rs"]);
    Ok(())
}

#[test]
fn no_leads_without_graph_expansion() -> Result<(), Box<dyn Error>> {
    let ids = picked(&[HANDLER, CART, UNRELATED], QUERY, 0)?;
    assert_eq!(ids, ["handler.go"]);
    Ok(())
}

#[test]
fn a_name_many_files_declare_leads_nowhere() -> Result<(), Box<dyn Error>> {
    let copy = "func loadCart(raw string) (Cart, error) {\n\treturn Cart{}, nil\n}\n";
    let documents = [HANDLER, ("a.go", copy), ("b.go", copy), ("c.go", copy)];
    let ids = picked(&documents, QUERY, 2)?;
    assert_eq!(ids, ["handler.go"]);
    Ok(())
}

#[test]
fn a_match_brings_the_package_variable_it_returns() -> Result<(), Box<dyn Error>> {
    let handler = (
        "handler.go",
        "// The handler rejects valid requests with a 400.\n\
         func Handle(w http.ResponseWriter, r *http.Request) {\n\
         \tif len(r.URL.Path) < 2 {\n\t\twriteError(w, errShortPath)\n\t}\n}\n",
    );
    let errors = (
        "errors.go",
        "var (\n\terrShortPath = errors.New(\"path too short\")\n)\n",
    );
    let ids = picked(&[handler, errors, UNRELATED], QUERY, 2)?;
    assert_eq!(ids, ["errors.go", "handler.go"]);
    Ok(())
}
