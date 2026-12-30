//! Only copied into a separately explicit unpublished protocol-fault build.
//! The profile is compiled into the helper, never read from runtime environment.
use std::sync::atomic::{AtomicBool, Ordering};

const PROFILE: &str = include_str!("registered-profile.txt");
static ARMED: AtomicBool = AtomicBool::new(false);

pub fn before_commit(target_revision: bool) {
    if !target_revision {
        return;
    }
    assert!(!ARMED.swap(true, Ordering::SeqCst), "one registered mutation only");
    let phase = match PROFILE {
        "control" | "post-commit-pre-emit-drop" => "off",
        "journal-write" => "journal-write",
        "database-write" => "database-write",
        "journal-sync" => "journal-sync",
        "database-sync" => "database-sync",
        _ => panic!("unregistered compiled profile"),
    };
    crate::fault_vfs::arm(phase);
}

fn report(commit_ok: bool, reply_intent: &str) {
    if ARMED.swap(false, Ordering::SeqCst) {
        let (calls, injected) = crate::fault_vfs::disarm();
        eprintln!("PROTOCOL_FAULT_EVENT {}", serde_json::json!({
            "profile": PROFILE, "commit_ok": commit_ok, "reply_intent": reply_intent,
            "callback_order": ["journal-write", "database-write", "journal-sync", "database-sync"],
            "calls": calls, "injected": injected,
            "protocol_ack_witness": false, "physical_power_loss": false
        }));
    }
}

pub fn commit_failed() {
    report(false, "commit-error-before-emit");
}

pub fn should_drop_reply() -> bool {
    if PROFILE == "post-commit-pre-emit-drop" && ARMED.load(Ordering::SeqCst) {
        report(true, "post-commit-pre-emit-drop");
        return true;
    }
    false
}

pub fn emit_path() {
    // This is an instrumentation witness of the attempted emit path only.
    // The independently launched SDK actor must prove any actual received ACK.
    report(true, "emit-path");
}
