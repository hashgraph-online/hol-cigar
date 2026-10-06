//! Explicit unpublished copied-source directory-sync controls, no runtime trigger.
use std::fs::File;
use std::io::{Error, ErrorKind, Result};
use std::sync::atomic::{AtomicU64, Ordering};
const PROFILE: &str = include_str!("registered-profile.txt");
static CALLS: AtomicU64 = AtomicU64::new(0);

pub fn sync(stage: &str, file: &File) -> Result<()> {
    assert!(matches!(
        stage,
        "parent-directory" | "store-directory" | "maintenance-directory"
    ));
    let index = CALLS
        .fetch_add(1, Ordering::SeqCst)
        .checked_add(1)
        .expect("call index overflow");
    let target = PROFILE
        .strip_prefix("pre-")
        .or_else(|| PROFILE.strip_prefix("post-"))
        == Some(stage);
    assert!(matches!(
        PROFILE,
        "control"
            | "pre-parent-directory"
            | "post-parent-directory"
            | "pre-store-directory"
            | "post-store-directory"
            | "pre-maintenance-directory"
            | "post-maintenance-directory"
    ));
    if target && PROFILE.starts_with("pre-") {
        report(stage, index, false, None, true);
        return Err(Error::new(
            ErrorKind::Other,
            "modeled directory sync failure",
        ));
    }
    let original = file.sync_all();
    report(
        stage,
        index,
        true,
        Some(original.is_ok()),
        target && original.is_ok(),
    );
    original?;
    if target {
        Err(Error::new(
            ErrorKind::Other,
            "modeled directory sync failure after successful delegation",
        ))
    } else {
        Ok(())
    }
}
fn report(stage: &str, index: u64, called: bool, ok: Option<bool>, modeled: bool) {
    eprintln!(
        "DIRECTORY_SYNC_EVENT {}",
        serde_json::json!({
            "schema": "cigar.directory-sync-witness.v1", "profile": PROFILE,
            "stage": stage, "call_index": index, "original_called": called,
            "original_ok": ok, "modeled_error": modeled, "physical_power_loss": false
        })
    );
}
