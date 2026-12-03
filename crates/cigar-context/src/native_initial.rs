//! Opt-in diagnostic ROOT-key release before graph/broker initialization.
//! A signature authenticates this scoped launch; it grants no physical authority.
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Stdin, Write};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

const PROFILE: &str = "cigar.native-initial-release.v1";
const WINDOW: Duration = Duration::from_secs(5);
const CLOCK_PROFILE: &str = "posix-clock-monotonic.v1";

fn monotonic_ns() -> std::io::Result<u64> {
    let value = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let seconds = u64::try_from(value.tv_sec).map_err(|_| refused())?;
    let nanos = u64::try_from(value.tv_nsec).map_err(|_| refused())?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|part| part.checked_add(nanos))
        .ok_or_else(refused)
}

fn refused() -> std::io::Error {
    std::io::Error::other("native initial signed release refused")
}

fn hex<const N: usize>(text: &str) -> std::io::Result<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused());
    }
    let mut output = [0; N];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (slot, &[high, low]) in output.iter_mut().zip(pairs) {
        let digit = |b: u8| {
            if b.is_ascii_digit() {
                b - b'0'
            } else {
                b - b'a' + 10
            }
        };
        *slot = digit(high) * 16 + digit(low);
    }
    Ok(output)
}

pub(super) fn check_dispatch(args: &[String], started: Instant) -> std::io::Result<()> {
    let original_end = args
        .get(5)
        .ok_or_else(refused)?
        .parse::<u64>()
        .map_err(|_| refused())?;
    if started.elapsed() >= WINDOW || monotonic_ns()? >= original_end {
        return Err(refused());
    }
    Ok(())
}

pub(super) struct Admission {
    pub(super) mode: String,
    pub(super) parent: i32,
}

pub(super) fn check_initial(args: &[String], started: Instant, parent: i32) -> std::io::Result<()> {
    check_dispatch(args, started)?;
    if rustix::process::getppid().map(|value| value.as_raw_nonzero().get()) != Some(parent) {
        return Err(refused());
    }
    Ok(())
}

pub(super) fn wait(args: &[String], started: Instant) -> std::io::Result<Admission> {
    let startup_posix_ns = monotonic_ns()?;
    let [flag, public_key, case, nonce, clock, deadline, mode] = args else {
        return Err(refused());
    };
    if flag != "--native-initial-root-signed-v1"
        || clock != CLOCK_PROFILE
        || !matches!(mode.as_str(), "--graph" | "--broker")
    {
        return Err(refused());
    }
    let key = VerifyingKey::from_bytes(&hex::<32>(public_key)?).map_err(|_| refused())?;
    hex::<32>(case)?;
    hex::<32>(nonce)?;
    let original_end = deadline.parse::<u64>().map_err(|_| refused())?;
    let now = monotonic_ns()?;
    if original_end.to_string() != deadline.as_str()
        || original_end <= now
        || original_end
            > startup_posix_ns
                .checked_add(5_000_000_000)
                .ok_or_else(refused)?
    {
        return Err(refused());
    }
    let pid = std::process::id();
    let parent = rustix::process::getppid()
        .ok_or_else(refused)?
        .as_raw_nonzero()
        .get();
    let argv: Vec<_> = std::env::args().collect();
    if argv.len() != 8
        || argv
            .iter()
            .any(|arg| arg.len() > 8192 || !arg.bytes().all(|b| (32..=126).contains(&b)))
    {
        return Err(refused());
    }
    let argv_bytes = serde_json::to_vec(&argv).map_err(|_| refused())?;
    let argv_sha256 = Sha256::digest(argv_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let message = format!(
        "{PROFILE}\n{pid}\n{parent}\n{argv_sha256}\n{case}\n{nonce}\nnative-initial\n0\n{mode}\n{CLOCK_PROFILE}\n{original_end}\n"
    );
    let ready = json!({"schema":"cigar.native-initial-ready.v1", "pid":pid, "parent_pid":parent,
        "argv_sha256":argv_sha256, "case":case, "nonce":nonce, "role":"native-initial", "ordinal":0,
        "mode":mode, "clock_profile":CLOCK_PROFILE, "original_deadline_ns":original_end.to_string(), "acceptance_authenticated":false});
    let mut encoded = serde_json::to_vec(&ready).map_err(|_| refused())?;
    encoded.push(b'\n');
    std::io::stdout().write_all(&encoded)?;
    std::io::stdout().flush()?;
    let (send, receive) = sync_channel(1);
    // No buffered prefetch: the existing worker codec owns all bytes after this line.
    let reader = std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut frame = Vec::with_capacity(129);
        let result = (|| -> std::io::Result<Vec<u8>> {
            loop {
                let mut byte = [0];
                if input.read(&mut byte)? != 1 {
                    return Err(refused());
                }
                frame.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(frame);
                }
                if frame.len() >= 129 {
                    return Err(refused());
                }
            }
        })();
        let _ = send.send(result);
    });
    let remaining = WINDOW
        .checked_sub(started.elapsed())
        .ok_or_else(refused)?
        .min(Duration::from_nanos(
            original_end
                .checked_sub(monotonic_ns()?)
                .ok_or_else(refused)?,
        ));
    let frame = receive.recv_timeout(remaining).map_err(|_| refused())??;
    reader.join().map_err(|_| refused())?;
    let signature = frame.strip_suffix(b"\n").ok_or_else(refused)?;
    let text = std::str::from_utf8(signature).map_err(|_| refused())?;
    key.verify_strict(
        message.as_bytes(),
        &Signature::from_bytes(&hex::<64>(text)?),
    )
    .map_err(|_| refused())?;
    if started.elapsed() >= WINDOW
        || monotonic_ns()? >= original_end
        || rustix::process::getppid().map(|value| value.as_raw_nonzero().get()) != Some(parent)
    {
        return Err(refused());
    }
    let ack = json!({"schema":"cigar.native-initial-released.v1", "pid":pid,
        "argv_sha256":argv_sha256, "case":case, "nonce":nonce, "role":"native-initial", "ordinal":0,
        "mode":mode, "clock_profile":CLOCK_PROFILE, "original_deadline_ns":original_end.to_string(), "acceptance_authenticated":false});
    let mut encoded = serde_json::to_vec(&ack).map_err(|_| refused())?;
    encoded.push(b'\n');
    std::io::stdout().write_all(&encoded)?;
    std::io::stdout().flush()?;
    if started.elapsed() >= WINDOW || monotonic_ns()? >= original_end {
        return Err(refused());
    }
    Ok(Admission {
        mode: mode.clone(),
        parent,
    })
}

/// Receive the genuine first codec frame under the SAME original clocks.
/// The returned buffered reader retains any pipelined following bytes.
pub(super) fn initial(
    args: &[String],
    started: Instant,
    maximum: usize,
    parent: i32,
) -> std::io::Result<(Vec<u8>, BufReader<Stdin>)> {
    check_initial(args, started, parent)?;
    let original_end = args
        .get(5)
        .ok_or_else(refused)?
        .parse::<u64>()
        .map_err(|_| refused())?;
    let (send, receive) = sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut input = BufReader::new(std::io::stdin());
        let mut frame = Vec::new();
        let result = input
            .by_ref()
            .take((maximum + 1) as u64)
            .read_until(b'\n', &mut frame);
        let result = match result {
            Ok(size) if size > 0 && size <= maximum && frame.last() == Some(&b'\n') => {
                Ok((frame, input))
            }
            _ => Err(refused()),
        };
        let _ = send.send(result);
    });
    let remaining = WINDOW
        .checked_sub(started.elapsed())
        .ok_or_else(refused)?
        .min(Duration::from_nanos(
            original_end
                .checked_sub(monotonic_ns()?)
                .ok_or_else(refused)?,
        ));
    let frame = receive.recv_timeout(remaining).map_err(|_| refused())??;
    reader.join().map_err(|_| refused())?;
    check_initial(args, started, parent)?;
    Ok(frame)
}
