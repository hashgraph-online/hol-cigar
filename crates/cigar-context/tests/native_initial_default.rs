//! Fresh default worker must fail closed on opt-in flags when feature is absent.
#![cfg(all(feature = "bpe", not(feature = "native-initial-admission")))]
#![allow(clippy::unwrap_used)]
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn actual_default_feature_refuses_native_admission_flags() -> std::io::Result<()> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cigar-context-worker"))
        .args([
            "--native-initial-root-signed-v1",
            &"a".repeat(64),
            &"a".repeat(64),
            &"b".repeat(64),
            "posix-clock-monotonic.v1",
            "999999999999999999",
            "--graph",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= end {
            child.kill()?;
            child.wait()?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "OriginalDefaultRefusalDeadline",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(4097)
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .take(4097)
        .read_to_end(&mut stderr)
        .unwrap();
    assert!(stdout.is_empty() && stderr.len() <= 4096);
    assert!(!child.wait()?.success());
    Ok(())
}
