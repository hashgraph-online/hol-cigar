//! Actual native processes; synthetic RAM-only signing keys grant no acceptance.
#![cfg(all(feature = "bpe", feature = "native-initial-admission", unix))]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct Native {
    child: Child,
    input: Option<ChildStdin>,
    output: Option<Receiver<Vec<u8>>>,
    output_thread: Option<JoinHandle<bool>>,
    stderr_thread: Option<JoinHandle<(Vec<u8>, bool)>>,
    ready: Value,
    test: &'static str,
    stdout_frames: Vec<Vec<u8>>,
    input_frames: Vec<Vec<u8>>,
    input_attempts: Vec<Value>,
    spawned_posix_ns: String,
    ready_posix_ns: Option<String>,
    records_root: Option<std::path::PathBuf>,
}

impl Native {
    fn start(test: &'static str, key: &SigningKey) -> Self {
        Self::start_mode(test, key, "--graph")
    }

    fn start_mode(test: &'static str, key: &SigningKey, mode: &str) -> Self {
        let public = key
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let clock = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let original_end = (u64::try_from(clock.tv_sec).unwrap() * 1_000_000_000
            + u64::try_from(clock.tv_nsec).unwrap()
            + 5_000_000_000)
            .to_string();
        let mut child = Command::new(env!("CARGO_BIN_EXE_cigar-context-worker"))
            .args([
                "--native-initial-root-signed-v1",
                &public,
                &"a".repeat(64),
                &"b".repeat(64),
                "posix-clock-monotonic.v1",
                &original_end,
                mode,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let spawned_posix_ns = posix_ns();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (send, receive) = sync_channel(4);
        let output_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = Vec::new();
                let result = reader.by_ref().take(4097).read_until(b'\n', &mut line);
                if result.is_err() || line.len() > 4096 {
                    if !line.is_empty() {
                        let _ = send.send(line);
                    }
                    return false;
                }
                if line.is_empty() {
                    return true;
                }
                if send.send(line).is_err() {
                    return true;
                }
            }
        });
        let stderr_thread = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let complete =
                stderr.by_ref().take(4097).read_to_end(&mut bytes).is_ok() && bytes.len() <= 4096;
            (bytes, complete)
        });
        // Establish original ownership before ANY ready read, decode or assertion.
        let mut owned = Self {
            child,
            input,
            output: Some(receive),
            output_thread: Some(output_thread),
            stderr_thread: Some(stderr_thread),
            ready: Value::Null,
            test,
            stdout_frames: Vec::new(),
            input_frames: Vec::new(),
            input_attempts: Vec::new(),
            spawned_posix_ns,
            ready_posix_ns: None,
            records_root: std::env::var("CIGAR_NATIVE_INITIAL_RECORDS")
                .ok()
                .map(std::path::PathBuf::from),
        };
        let line = owned
            .output
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        owned.stdout_frames.push(line.clone());
        owned.ready_posix_ns = Some(posix_ns());
        owned.ready = serde_json::from_slice(&line).unwrap();
        assert_eq!(owned.ready["schema"], "cigar.native-initial-ready.v1");
        assert_eq!(owned.ready["pid"], owned.child.id());
        assert_eq!(owned.ready["parent_pid"], std::process::id());
        assert_eq!(owned.ready["acceptance_authenticated"], false);
        owned
    }

    fn signature(&self, key: &SigningKey) -> Vec<u8> {
        Self::signed(key, &self.message())
    }

    fn message(&self) -> String {
        format!(
            "cigar.native-initial-release.v1\n{}\n{}\n{}\n{}\n{}\nnative-initial\n0\n{}\nposix-clock-monotonic.v1\n{}\n",
            self.child.id(),
            std::process::id(),
            self.ready["argv_sha256"].as_str().unwrap(),
            self.ready["case"].as_str().unwrap(),
            self.ready["nonce"].as_str().unwrap(),
            self.ready["mode"].as_str().unwrap(),
            self.ready["original_deadline_ns"].as_str().unwrap()
        )
    }

    fn signed(key: &SigningKey, message: &str) -> Vec<u8> {
        let mut encoded = key
            .sign(message.as_bytes())
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes();
        encoded.push(b'\n');
        encoded
    }

    fn write_attempt(&mut self, frame: &[u8]) -> std::io::Result<()> {
        assert!(
            self.input_frames.len() < 4 && self.input_attempts.len() < 8 && frame.len() <= 4096
        );
        let started = posix_ns();
        let mut completed = 0;
        let result = (|| -> std::io::Result<()> {
            let input = self
                .input
                .as_mut()
                .ok_or_else(|| std::io::Error::other("OriginalNativeInputClosed"))?;
            while completed < frame.len() {
                match input.write(&frame[completed..]) {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(size) => {
                        completed += size;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            input.flush()
        })();
        self.input_attempts.push(json!({"frame":frame, "started_posix_ns":started,
            "finished_posix_ns":posix_ns(), "completed_bytes":completed,
            "completed":result.is_ok(), "error_kind":result.as_ref().err().map(|error| format!("{:?}", error.kind()))}));
        if result.is_ok() {
            self.input_frames.push(frame.to_vec());
        }
        result
    }

    fn write(&mut self, frame: &[u8]) {
        self.write_attempt(frame).unwrap();
    }

    fn next(&mut self) -> Value {
        let line = self
            .output
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        self.stdout_frames.push(line.clone());
        serde_json::from_slice(&line).unwrap()
    }

    fn finish(
        &mut self,
        expected_success: Option<bool>,
        panicking: bool,
    ) -> (Option<bool>, bool, bool, bool) {
        let end = Instant::now() + Duration::from_secs(5);
        let cleanup_started_posix_ns = posix_ns();
        self.input.take();
        let mut errors: Vec<String> = Vec::new();
        let mut status = None;
        let mut kill_sent = false;
        loop {
            match self.child.try_wait() {
                Ok(Some(value)) => {
                    status = Some(value);
                    break;
                }
                Ok(None) => {}
                Err(error) => {
                    errors.push(format!("wait:{:?}", error.kind()));
                    break;
                }
            }
            if !kill_sent && (panicking || Instant::now() + Duration::from_millis(100) >= end) {
                match self.child.kill() {
                    Ok(()) => {
                        kill_sent = true;
                    }
                    Err(error) => {
                        errors.push(format!("kill:{:?}", error.kind()));
                        break;
                    }
                }
            }
            if Instant::now() >= end {
                errors.push("OriginalNativeWaitDeadline".into());
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut remaining_output = Vec::new();
        if let Some(receive) = self.output.take() {
            loop {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    errors.push("OriginalNativeOutputCleanupDeadline".into());
                    break;
                }
                match receive.recv_timeout(remaining) {
                    Ok(line) => {
                        if remaining_output.len() >= 8 {
                            errors.push("OriginalNativeOutputFrameBound".into());
                            break;
                        }
                        remaining_output.push(line);
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(_) => {
                        errors.push("OriginalNativeOutputCleanupDeadline".into());
                        break;
                    }
                }
            }
        }
        let stdout_complete = if let Some(thread) = self.output_thread.take() {
            while !thread.is_finished() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            if thread.is_finished() {
                thread.join().unwrap_or(false)
            } else {
                errors.push("OriginalNativeStdoutJoinDeadline".into());
                false
            }
        } else {
            false
        };
        let mut stderr = Vec::new();
        let stderr_joined = if let Some(thread) = self.stderr_thread.take() {
            while !thread.is_finished() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            if thread.is_finished() {
                match thread.join() {
                    Ok((bytes, complete)) => {
                        stderr = bytes;
                        complete
                    }
                    Err(_) => {
                        errors.push("OriginalNativeStderrReaderFailure".into());
                        false
                    }
                }
            } else {
                errors.push("OriginalNativeStderrJoinDeadline".into());
                false
            }
        } else {
            false
        };
        let complete = status.is_some()
            && stdout_complete
            && stderr_joined
            && stderr.len() <= 4096
            && errors.is_empty();
        let actual_success = status.as_ref().map(|value| value.success());
        let no_remaining = remaining_output.is_empty();
        let mut publication_complete = self.records_root.is_none();
        if let Some(root) = &self.records_root {
            let path = root.join(format!("{}.json", self.test));
            let value = json!({"schema":"cigar.native-initial-fixture-terminal.v1", "case":self.test,
                "pid":self.child.id(), "ready":self.ready,
                "spawned_posix_ns":self.spawned_posix_ns, "ready_posix_ns":self.ready_posix_ns,
                "cleanup_started_posix_ns":cleanup_started_posix_ns, "cleanup_finished_posix_ns":posix_ns(),
                "exit_code":status.as_ref().and_then(|value| value.code()),
                "exit_signal":status.as_ref().and_then(|value| value.signal()), "original_kill_sent":kill_sent, "success":actual_success,
                "expected_success":expected_success, "fixture_panicking":panicking,
                "stdout_joined":stdout_complete, "stderr_joined":stderr_joined, "stderr_bytes":stderr,
                "remaining_stdout":remaining_output, "original_stdout_frames":self.stdout_frames,
                "original_input_frames":self.input_frames, "original_input_attempts":self.input_attempts, "cleanup_errors":errors,
                "cleanup_complete":complete, "acceptance_authenticated":false});
            let published = (|| -> std::io::Result<()> {
                let bytes = serde_json::to_vec(&value)?;
                if bytes.len() > 131072 {
                    return Err(std::io::Error::other("OriginalNativeReceiptBound"));
                }
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                file.write_all(&bytes)
            })();
            publication_complete = published.is_ok();
            if published.is_err() {
                eprintln!("OriginalNativeFixtureReceiptPublicationFailed");
            }
        }
        (actual_success, complete, no_remaining, publication_complete)
    }

    fn terminal(&mut self, expected_success: bool) {
        let (actual_success, complete, no_remaining, publication_complete) =
            self.finish(Some(expected_success), false);
        // All original receipts/streams are retained BEFORE assertions can unwind.
        assert_eq!(actual_success, Some(expected_success));
        assert!(complete, "OriginalNativeCleanupIncomplete");
        assert!(
            publication_complete,
            "OriginalNativeFixtureReceiptPublicationFailed"
        );
        assert!(
            no_remaining,
            "NoInitializationOrReleaseResponseAfterRefusal"
        );
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        if self.output_thread.is_some() || self.stderr_thread.is_some() {
            // Never renew per-reader cleanup clocks or mask an existing panic.
            let _ = self.finish(None, std::thread::panicking());
        }
    }
}

fn posix_ns() -> String {
    let value = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (u64::try_from(value.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(value.tv_nsec).unwrap())
        .to_string()
}

#[test]
fn actual_signed_original_native_initial_then_work() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_signed_original_native_initial_then_work", &key);
    assert!(
        worker
            .output
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_millis(30))
            .is_err()
    );
    let mut pipeline = worker.signature(&key);
    pipeline.extend_from_slice(
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n",
    );
    worker.write(&pipeline);
    assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
    assert_eq!(worker.next()["ok"], true);
    worker.terminal(true);
}

#[test]
fn actual_invalid_signature_never_initializes() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let other = SigningKey::from_bytes(&[18; 32]);
    let mut worker = Native::start("actual_invalid_signature_never_initializes", &key);
    let mut rejected = worker.signature(&other);
    rejected.extend_from_slice(
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n",
    );
    worker.write(&rejected);
    worker.terminal(false);
}

#[test]
fn actual_denied_eof_never_initializes() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_denied_eof_never_initializes", &key);
    worker.terminal(false);
}

#[test]
fn actual_expired_original_window_never_initializes() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_expired_original_window_never_initializes", &key);
    let end = Instant::now() + Duration::from_secs(6);
    while worker.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < end, "OriginalNativeStartupDeadline");
        std::thread::sleep(Duration::from_millis(10));
    }
    worker.terminal(false);
}

#[test]
fn actual_early_original_exit_retains_terminal() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_early_original_exit_retains_terminal", &key);
    worker.child.kill().unwrap();
    worker.terminal(false);
}

#[test]
fn actual_unsigned_codec_input_never_initializes() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_unsigned_codec_input_never_initializes", &key);
    worker.write(b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n{\"id\":2,\"command\":{\"op\":\"stats\"}}\n");
    worker.terminal(false);
}

#[test]
fn actual_oversize_release_then_init_never_initializes() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_oversize_release_then_init_never_initializes", &key);
    let mut rejected = vec![b'a'; 130];
    rejected.extend_from_slice(
        b"\n{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n",
    );
    worker.write(&rejected);
    worker.terminal(false);
}

#[cfg(feature = "broker")]
#[test]
fn actual_bad_release_pipelined_broker_init_never_starts_listener() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let other = SigningKey::from_bytes(&[18; 32]);
    let mut worker = Native::start_mode(
        "actual_bad_release_pipelined_broker_init_never_starts_listener",
        &key,
        "--broker",
    );
    let mut rejected = worker.signature(&other);
    rejected.extend_from_slice(
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\",\"transport\":{}}}\n",
    );
    worker.write(&rejected);
    worker.terminal(false);
}

#[cfg(feature = "broker")]
#[test]
fn actual_signed_broker_pipeline_handoff_then_work() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start_mode(
        "actual_signed_broker_pipeline_handoff_then_work",
        &key,
        "--broker",
    );
    let mut pipeline = worker.signature(&key);
    pipeline.extend_from_slice(
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\",\"transport\":{}}}\n",
    );
    worker.write(&pipeline);
    assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
    let hello = worker.next();
    assert_eq!(hello["outcome"]["status"], "ok");
    assert_eq!(hello["outcome"]["result"]["host"], "127.0.0.1");
    worker.terminal(true);
}

#[test]
fn actual_signed_identity_field_substitutions_never_initialize() {
    let key = SigningKey::from_bytes(&[17; 32]);
    for (index, label) in [(1, "pid"), (3, "argv"), (4, "case"), (5, "nonce")] {
        let mut worker = Native::start(
            "actual_signed_identity_field_substitutions_never_initialize",
            &key,
        );
        let original = worker.message();
        let mut fields = original.lines().map(String::from).collect::<Vec<_>>();
        fields[index] = if label == "pid" {
            (worker.child.id() + 1).to_string()
        } else {
            "c".repeat(64)
        };
        let mut rejected = Native::signed(&key, &(fields.join("\n") + "\n"));
        rejected.extend_from_slice(
            b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n",
        );
        worker.write(&rejected);
        // Each original has its own exclusive evidence file.
        worker.test = match label {
            "pid" => "actual_signed_identity_field_substitutions_pid",
            "argv" => "actual_signed_identity_field_substitutions_argv",
            "case" => "actual_signed_identity_field_substitutions_case",
            _ => "actual_signed_identity_field_substitutions_nonce",
        };
        worker.terminal(false);
    }
}

#[test]
fn actual_framework_clock_profile_refused_before_ready() -> std::io::Result<()> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cigar-context-worker"))
        .args([
            "--native-initial-root-signed-v1",
            &"a".repeat(64),
            &"a".repeat(64),
            &"b".repeat(64),
            "framework-monotonic.v1",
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
            return Err(std::io::Error::other(
                "OriginalNativeProfileRefusalDeadline",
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

#[test]
fn actual_signature_init_next_command_same_write() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_signature_init_next_command_same_write", &key);
    let mut bytes = worker.signature(&key);
    bytes.extend_from_slice(b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n{\"id\":2,\"command\":{\"op\":\"stats\"}}\n");
    worker.write(&bytes);
    assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
    let init = worker.next();
    assert_eq!(init["id"], 1);
    assert_eq!(init["ok"], true);
    let stats = worker.next();
    assert_eq!(stats["id"], 2);
    assert_eq!(stats["ok"], true);
    worker.terminal(true);
}

fn late_init(test: &'static str, mode: &str) {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start_mode(test, &key, mode);
    worker.write(&worker.signature(&key));
    assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
    let end = worker.ready["original_deadline_ns"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    while posix_ns().parse::<u64>().unwrap() <= end + 20_000_000 {
        std::thread::sleep(Duration::from_millis(10));
    }
    let frame: &[u8] = if mode == "--broker" {
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\",\"transport\":{}}}\n"
    } else {
        b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\"}}\n"
    };
    let attempted = worker.write_attempt(frame);
    let attempt = worker.input_attempts.last().unwrap();
    assert_eq!(attempt["completed"], attempted.is_ok());
    assert_eq!(attempt["frame"], json!(frame));
    assert!(
        attempt["started_posix_ns"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > end
    );
    assert!(attempt["completed_bytes"].as_u64().unwrap() <= frame.len() as u64);
    assert_eq!(
        worker.input_frames.len(),
        if attempted.is_ok() { 2 } else { 1 }
    );
    if attempted.is_err() {
        assert!(attempt["error_kind"].is_string());
    }
    // Confirmed writes and failed/partial late attempts remain distinct.
    // terminal(false) requires nonzero/signalled original exit and no init reply.
    worker.terminal(false);
}

#[test]
fn actual_graph_init_after_original_deadline_refused() {
    late_init(
        "actual_graph_init_after_original_deadline_refused",
        "--graph",
    );
}

#[cfg(feature = "broker")]
#[test]
fn actual_broker_init_after_original_deadline_refused() {
    late_init(
        "actual_broker_init_after_original_deadline_refused",
        "--broker",
    );
}

#[cfg(feature = "broker")]
#[test]
#[expect(
    clippy::panic,
    reason = "the test observes cleanup during an intentional panic"
)]
fn actual_broker_error_panic_retains_original_raw_terminal() {
    let root = std::env::var("CIGAR_NATIVE_INITIAL_RECORDS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!(
                "cigar-native-panic-{}-{}",
                std::process::id(),
                posix_ns()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            path
        });
    let case = "actual_broker_error_panic_retains_original_raw_terminal";
    let panic = std::panic::catch_unwind(|| {
        let key = SigningKey::from_bytes(&[17; 32]);
        let mut worker = Native::start_mode(case, &key, "--broker");
        worker.records_root = Some(root.clone());
        let mut bytes = worker.signature(&key);
        bytes.extend_from_slice(b"{\"id\":1,\"command\":{\"op\":\"init\",\"domain\":\"native-test\",\"transport\":{\"max_connections\":0}}}\n");
        worker.write(&bytes);
        assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
        let actual = worker.next();
        assert_eq!(actual["outcome"]["status"], "error");
        panic!("SyntheticOwnedFixturePanicAfterActualBrokerError");
    });
    assert!(panic.is_err());
    let body = std::fs::read(root.join(format!("{case}.json"))).unwrap();
    let terminal: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(terminal["fixture_panicking"], true);
    assert_eq!(terminal["cleanup_complete"], true);
    assert_eq!(terminal["stdout_joined"], true);
    assert_eq!(terminal["stderr_joined"], true);
    let frames = terminal["original_stdout_frames"].as_array().unwrap();
    let last: Vec<u8> = frames
        .last()
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|byte| u8::try_from(byte.as_u64().unwrap()).unwrap())
        .collect();
    let actual: Value = serde_json::from_slice(&last).unwrap();
    assert_eq!(actual["outcome"]["status"], "error");
    assert!(actual["outcome"].get("error").is_some());
    assert_eq!(terminal["acceptance_authenticated"], false);
}

#[test]
fn actual_signed_non_init_codec_command_refused() {
    let key = SigningKey::from_bytes(&[17; 32]);
    let mut worker = Native::start("actual_signed_non_init_codec_command_refused_graph", &key);
    let mut bytes = worker.signature(&key);
    bytes.extend_from_slice(b"{\"id\":1,\"command\":{\"op\":\"stats\"}}\n");
    worker.write(&bytes);
    assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
    worker.terminal(false);
    #[cfg(feature = "broker")]
    {
        let mut worker = Native::start_mode(
            "actual_signed_non_init_codec_command_refused_broker",
            &key,
            "--broker",
        );
        let mut bytes = worker.signature(&key);
        bytes.extend_from_slice(b"{\"id\":1,\"command\":{\"op\":\"close\"}}\n");
        worker.write(&bytes);
        assert_eq!(worker.next()["schema"], "cigar.native-initial-released.v1");
        worker.terminal(false);
    }
}
