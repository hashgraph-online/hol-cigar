//! Definitions outrank mentions in Go, TypeScript and Rust, not only in Python-style code.

use hol_cigar::{
    ContextGraph, ContextRequest, ContextSnapshot, Document, GraphLimits, Utf8ByteCounter,
};
use std::error::Error;

fn pick_one(documents: &[(&str, &str)], query: &str) -> Result<String, Box<dyn Error>> {
    let mut graph = ContextGraph::new("declarations", GraphLimits::default())?;
    for (id, text) in documents {
        graph.upsert(Document::new(*id, format!("src/{id}"), *text))?;
    }
    let snapshot: ContextSnapshot = graph.compile(
        &ContextRequest {
            query: query.into(),
            max_tokens: 8192,
            max_blocks: 1,
            ..ContextRequest::default()
        },
        &Utf8ByteCounter,
    )?;
    let ids = snapshot
        .blocks()
        .iter()
        .flat_map(|block| block.citations.iter().map(|c| c.node_id.clone()))
        .collect::<Vec<_>>();
    Ok(ids.join(","))
}

#[test]
fn go_method_definition_outranks_its_callers() -> Result<(), Box<dyn Error>> {
    let picked = pick_one(
        &[
            (
                "router.go",
                "// Repro for the off-by-one: srv.ServeHTTP drops the last byte.\n\
                 srv.ServeHTTP(w, r)\nsrv.ServeHTTP(w2, r2)\n",
            ),
            (
                "server.go",
                "func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {\n\
                 \ts.mu.Lock()\n\tdefer s.mu.Unlock()\n}\n",
            ),
        ],
        "fix the off-by-one in ServeHTTP",
    )?;
    assert_eq!(picked, "server.go");
    Ok(())
}

#[test]
fn typescript_arrow_definition_outranks_its_callers() -> Result<(), Box<dyn Error>> {
    let picked = pick_one(
        &[
            (
                "app.ts",
                "const a = formatPrice(1);\nconst b = formatPrice(2);\n\
                 // formatPrice rounds\nexport { formatPrice };\n",
            ),
            (
                "price.ts",
                "export const formatPrice = (cents: number): string => {\n\
                 \treturn (cents / 100).toFixed(2);\n};\n",
            ),
        ],
        "formatPrice shows the wrong decimals",
    )?;
    assert_eq!(picked, "price.ts");
    Ok(())
}

#[test]
fn rust_impl_block_outranks_its_users() -> Result<(), Box<dyn Error>> {
    let picked = pick_one(
        &[
            (
                "main.rs",
                "// Ledger totals drift after apply on long runs.\nlet ledger = Ledger::new();\nledger.apply(entry);\n",
            ),
            (
                "ledger.rs",
                "impl Ledger {\n    pub fn apply(&mut self, entry: Entry) {\n        self.total += entry.amount;\n    }\n}\n",
            ),
        ],
        "Ledger totals drift on long runs",
    )?;
    assert_eq!(picked, "ledger.rs");
    Ok(())
}
