//! Benchmark-only owned issuer/verifier. Private keys never leave this process.
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
};
use zeroize::Zeroize;

const LIMIT: usize = 65536;
static ORIGINAL_END: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn deadline() -> Result<()> {
    require(
        now() < ORIGINAL_END.load(std::sync::atomic::Ordering::Relaxed),
        "OriginalBackendDeadline",
    )
}
const PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
type Result<T> = std::result::Result<T, &'static str>;
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
#[cfg(not(target_os = "macos"))]
fn now() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
#[cfg(target_os = "macos")]
fn now() -> u64 {
    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_absolute_time() -> u64;
        fn mach_timebase_info(info: *mut Timebase) -> i32;
    }
    let mut info = Timebase { numer: 0, denom: 0 };
    // Same kernel clock domain used by CPython monotonic_ns and Node hrtime.
    // Native-initial argv deadlines remain their separate POSIX clock values.
    let status = unsafe { mach_timebase_info(&mut info) };
    if status != 0 || info.numer == 0 || info.denom == 0 {
        eprintln!("OriginalObservationClockUnavailable");
        std::process::exit(1);
    }
    let ticks = unsafe { mach_absolute_time() };
    let ns = u128::from(ticks) * u128::from(info.numer) / u128::from(info.denom);
    u64::try_from(ns).unwrap_or_else(|_| {
        eprintln!("OriginalObservationClockOverflow");
        std::process::exit(1);
    })
}
fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or("OriginalStringRequired")
}
fn ns(v: &Value) -> Result<u64> {
    let s = text(v)?;
    require(
        !s.is_empty()
            && s.len() <= 19
            && s.as_bytes()[0] != b'0'
            && s.bytes().all(|x| x.is_ascii_digit()),
        "ClockRequired",
    )?;
    let n: u64 = s.parse().map_err(|_| "ClockRequired")?;
    require(n < 1u64 << 63, "ClockRequired")?;
    Ok(n)
}
fn digest(v: &Value) -> Result<&str> {
    let s = text(v)?;
    require(
        s.len() == 64
            && s.bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
        "OriginalDigestRequired",
    )?;
    Ok(s)
}
fn closed(v: &Value, keys: &[&str]) -> Result<()> {
    let m = v.as_object().ok_or("OriginalClosedObject")?;
    require(
        m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)),
        "OriginalClosedObject",
    )
}
fn canonical(v: &Value) -> Result<Vec<u8>> {
    fn check(v: &Value, depth: usize) -> Result<()> {
        require(depth <= 12, "CanonicalDepth")?;
        match v {
            Value::Number(n) => require(
                n.as_i64()
                    .is_some_and(|x| x.unsigned_abs() <= 9_007_199_254_740_991)
                    || n.as_u64().is_some_and(|x| x <= 9_007_199_254_740_991),
                "CanonicalInteger",
            )?,
            Value::String(s) => require(
                s.len() <= 8192 && s.bytes().all(|x| (0x20..=0x7e).contains(&x)),
                "CanonicalAscii",
            )?,
            Value::Array(a) => {
                require(a.len() <= 8192, "CanonicalArray")?;
                for x in a {
                    check(x, depth + 1)?;
                }
            }
            Value::Object(m) => {
                require(m.len() <= 64, "CanonicalKeys")?;
                for (k, x) in m {
                    require(
                        k.as_bytes().first().is_some_and(|x| x.is_ascii_lowercase())
                            && k.bytes()
                                .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'_'),
                        "CanonicalKey",
                    )?;
                    check(x, depth + 1)?;
                }
            }
            _ => (),
        }
        Ok(())
    }
    check(v, 0)?;
    let mut b = serde_json::to_vec(v).map_err(|_| "OriginalCanonicalJson")?;
    b.push(b'\n');
    require(b.len() <= LIMIT, "CanonicalBound")?;
    Ok(b)
}
fn frame(input: &mut impl Read) -> Result<Value> {
    let mut b = Vec::new();
    loop {
        deadline()?;
        let mut x = [0u8];
        match input.read(&mut x) {
            Ok(0) => return Err("IssuerUnexpectedEOF"),
            Ok(_) => (),
            Err(_) => return Err("OriginalInputRead"),
        };
        b.push(x[0]);
        require(b.len() <= LIMIT, "IssuerFrameBound")?;
        if x[0] == 10 {
            break;
        }
    }
    let v: Value = serde_json::from_slice(&b).map_err(|_| "OriginalJsonFrame")?;
    require(canonical(&v)? == b, "IssuerCanonicalFrame")?;
    Ok(v)
}
fn emit(v: &Value) -> Result<()> {
    let b = canonical(v)?;
    require(b.len() <= LIMIT, "IssuerOutputBound")?;
    let mut out = std::io::stdout().lock();
    out.write_all(&b)
        .and_then(|_| out.flush())
        .map_err(|_| "OriginalOutputWrite")
}
fn descriptor(v: &Value) -> Result<()> {
    closed(v, &["path", "bytes", "sha256"])?;
    require(
        text(&v["path"])?.starts_with('/')
            && v["bytes"].as_u64().is_some_and(|x| x <= 512 * 1024 * 1024),
        "OriginalDescriptorRequired",
    )?;
    digest(&v["sha256"])?;
    Ok(())
}
fn identity(v: &Value) -> Result<()> {
    closed(v, &["pid", "birth", "executable", "argv", "boot"])?;
    require(
        v["pid"].as_u64().is_some_and(|x| x > 0 && x < 1 << 31),
        "OriginalPidRequired",
    )?;
    digest(&v["birth"])?;
    descriptor(&v["executable"])?;
    let a = v["argv"].as_array().ok_or("OriginalArgvRequired")?;
    require(
        !a.is_empty()
            && a.len() <= 32
            && a.iter().all(|x| x.as_str().is_some_and(|s| !s.is_empty())),
        "OriginalArgvRequired",
    )?;
    let b = text(&v["boot"])?;
    require(
        b.len() == 36 && b.bytes().all(|x| x.is_ascii_hexdigit() || x == b'-'),
        "OriginalBootRequired",
    )
}
fn request(v: &Value) -> Result<()> {
    closed(
        v,
        &[
            "schema",
            "registration",
            "case",
            "role",
            "ordinal",
            "child",
            "parent",
            "nonce",
            "started_ns",
            "expiry_ns",
            "inventories",
        ],
    )?;
    require(
        v["schema"] == "cigar.child-authentication-request.v2",
        "RequestVersionRequired",
    )?;
    descriptor(&v["registration"])?;
    digest(&v["case"])?;
    digest(&v["nonce"])?;
    require(
        [
            "actor",
            "resource-monitor",
            "protocol",
            "native-initial",
            "native-maintenance",
            "native-final",
            "compactor-preflight",
            "compactor-copy",
        ]
        .contains(&text(&v["role"])?),
        "OriginalRoleRequired",
    )?;
    require(
        v["ordinal"].as_u64().is_some_and(|x| x <= 100000),
        "OriginalOrdinalRequired",
    )?;
    identity(&v["child"])?;
    identity(&v["parent"])?;
    require(
        v["child"]["pid"] != v["parent"]["pid"] && v["child"]["boot"] == v["parent"]["boot"],
        "OriginalLineageRequired",
    )?;
    let start = ns(&v["started_ns"])?;
    let end = ns(&v["expiry_ns"])?;
    require(
        end > start && end - start <= 30_000_000_000,
        "OriginalLeaseBound",
    )?;
    let a = v["inventories"].as_array().ok_or("InventoryClosure")?;
    require(!a.is_empty() && a.len() <= 16, "InventoryClosure")?;
    let mut paths = BTreeSet::new();
    for p in a {
        closed(p, &["path", "bytes", "sha256", "profile"])?;
        descriptor(&json!({"path":p["path"],"bytes":p["bytes"],"sha256":p["sha256"]}))?;
        require(
            p["bytes"]
                .as_u64()
                .is_some_and(|x| x > 0 && x <= 32 * 1024 * 1024)
                && p["profile"] == "cigar.provider-inventory-profile.v1"
                && paths.insert(text(&p["path"])?),
            "InventoryProfile",
        )?;
    }
    Ok(())
}
fn request_binding(v: &Value) -> Result<String> {
    let mut b = v.as_object().ok_or("OriginalClosedObject")?.clone();
    for k in ["schema", "nonce", "started_ns", "expiry_ns"] {
        b.remove(k);
    }
    Ok(sha(&canonical(&Value::Object(b))?))
}
fn b64(v: &Value) -> Result<Vec<u8>> {
    let s = text(v)?;
    let b = STANDARD.decode(s).map_err(|_| "OriginalBase64Required")?;
    require(STANDARD.encode(&b) == s, "OriginalBase64Required")?;
    Ok(b)
}
fn issuer() -> Result<()> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| "OriginalEntropyUnavailable")?;
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    let mut spki = PREFIX.to_vec();
    spki.extend(key.verifying_key().as_bytes());
    let public = STANDARD.encode(&spki);
    let key_pin = sha(&spki);
    emit(
        &json!({"schema":"cigar.original-issuer-ready.v1","public_spki":public,"key_sha256":key_pin}),
    )?;
    let mut input = std::io::stdin().lock();
    let mut policy: Option<String> = None;
    let mut expiry = 0;
    let mut serial = 0;
    let mut enrollments = BTreeSet::new();
    let mut consumed = BTreeSet::new();
    loop {
        let p = frame(&mut input)?;
        let op = text(&p["operation"])?;
        match op {
            "enroll" => {
                closed(&p, &["operation", "policy_sha256", "expiry_ns", "requests"])?;
                require(policy.is_none(), "IssuerRootEnrollment")?;
                let hash = digest(&p["policy_sha256"])?;
                expiry = ns(&p["expiry_ns"])?;
                let t = now();
                let a = p["requests"].as_array().ok_or("IssuerEnrollmentLease")?;
                require(
                    t < expiry && expiry - t <= 30_000_000_000 && !a.is_empty() && a.len() <= 128,
                    "IssuerEnrollmentLease",
                )?;
                for r in a {
                    request(r)?;
                    require(
                        enrollments.insert(request_binding(r)?),
                        "IssuerDuplicateEnrollment",
                    )?;
                }
                policy = Some(hash.to_owned());
                emit(
                    &json!({"schema":"cigar.original-issuer-enrolled.v1","policy_sha256":hash,"enrollments":enrollments.len()}),
                )?;
            }
            "issue" | "issue_native_initial" => {
                closed(&p, &["operation", "request"])?;
                let r = &p["request"];
                request(r)?;
                require(
                    policy.is_some()
                        && now() < expiry
                        && serial < 128
                        && !consumed.contains(text(&r["nonce"])?),
                    "IssuerOriginalLeaseOrReplay",
                )?;
                consumed.insert(text(&r["nonce"])?.to_owned());
                serial += 1;
                require(
                    enrollments.contains(&request_binding(r)?),
                    "IssuerUnenrolledOriginalRole",
                )?;
                let issued = now();
                require(
                    ns(&r["started_ns"])? <= issued
                        && issued < ns(&r["expiry_ns"])?
                        && ns(&r["expiry_ns"])? <= expiry,
                    "IssuerRequestChronology",
                )?;
                let verdict = json!({"schema":"cigar.root-signed-observation-verdict.v1","scope":"signed-observation-only","acceptance_enabled":false,"request":r,"request_sha256":sha(&canonical(r)?),"policy_sha256":policy,"key_sha256":key_pin,"issued_ns":issued.to_string(),"expiry_ns":r["expiry_ns"]});
                let envelope = json!({"schema":"cigar.root-signed-observation-envelope.v1","public_spki":public,"signature":STANDARD.encode(key.sign(&canonical(&verdict)?).to_bytes()),"verdict":verdict});
                if op == "issue" {
                    emit(&envelope)?;
                } else {
                    let a = r["child"]["argv"]
                        .as_array()
                        .ok_or("IssuerNativeInitialRegisteredCommand")?;
                    let pubhex = key
                        .verifying_key()
                        .as_bytes()
                        .iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<String>();
                    require(
                        r["role"] == "native-initial"
                            && r["ordinal"] == 0
                            && a.len() == 8
                            && a[0] == r["child"]["executable"]["path"]
                            && a[1] == "--native-initial-root-signed-v1"
                            && a[2] == pubhex
                            && a[3] == r["case"]
                            && a[4] == r["nonce"]
                            && a[5] == "posix-clock-monotonic.v1"
                            && ["--graph", "--broker"].contains(&text(&a[7])?),
                        "IssuerNativeInitialRegisteredCommand",
                    )?;
                    let clock = text(&a[6])?;
                    require(
                        !clock.is_empty()
                            && clock.len() <= 20
                            && clock.as_bytes()[0] != b'0'
                            && clock.bytes().all(|x| x.is_ascii_digit()),
                        "IssuerNativeInitialRegisteredCommand",
                    )?;
                    let mut argv = canonical(&r["child"]["argv"])?;
                    argv.pop();
                    let message = format!(
                        "cigar.native-initial-release.v1\n{}\n{}\n{}\n{}\n{}\nnative-initial\n0\n{}\n{}\n{}\n",
                        r["child"]["pid"],
                        r["parent"]["pid"],
                        sha(&argv),
                        text(&r["case"])?,
                        text(&r["nonce"])?,
                        text(&a[7])?,
                        text(&a[5])?,
                        clock
                    );
                    let signature = key
                        .sign(message.as_bytes())
                        .to_bytes()
                        .iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<String>();
                    emit(
                        &json!({"schema":"cigar.original-issuer-native-initial.v1","envelope":envelope,"native_signature":signature,"native_message_sha256":sha(message.as_bytes())}),
                    )?;
                }
            }
            "close" => {
                closed(&p, &["operation"])?;
                let stdin = std::io::stdin();
                let flags = rustix::fs::fcntl_getfl(&stdin).map_err(|_| "IssuerInputFlags")?;
                rustix::fs::fcntl_setfl(&stdin, flags | rustix::fs::OFlags::NONBLOCK)
                    .map_err(|_| "IssuerInputFlags")?;
                let mut extra = [0u8];
                match input.read(&mut extra) {
                    Ok(0) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                    _ => return Err("IssuerClosedTrailingInput"),
                };
                require(policy.is_some(), "IssuerClosedOperation")?;
                emit(&json!({"schema":"cigar.original-issuer-closed.v1","issued":serial}))?;
                return Ok(());
            }
            _ => return Err("IssuerClosedOperation"),
        }
    }
}
fn file_pin(v: &Value) -> Result<()> {
    descriptor(v)?;
    let path = std::path::Path::new(text(&v["path"])?);
    require(
        path.canonicalize().map_err(|_| "OriginalCanonicalSource")? == path,
        "OriginalCanonicalSource",
    )?;
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| "OriginalSourceOpen")?;
    let mut f = File::from(fd);
    let before = f.metadata().map_err(|_| "OriginalSourceStat")?;
    fn id(m: &std::fs::Metadata) -> (u64, u64, u32, u32, u32, u64, i64, i64, i64, i64, u64) {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.gid(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.nlink(),
        )
    }
    require(
        before.is_file()
            && before.mode() & 0o022 == 0
            && (before.uid() == 0 || before.uid() == rustix::process::getuid().as_raw()),
        "OriginalSourceOwnerMode",
    )?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut b = [0u8; 65536];
    loop {
        deadline()?;
        let n = f.read(&mut b).map_err(|_| "OriginalSourceRead")?;
        if n == 0 {
            break;
        }
        count += n as u64;
        require(
            count <= v["bytes"].as_u64().unwrap_or(0),
            "OriginalSourceSize",
        )?;
        hash.update(&b[..n]);
    }
    require(
        count == v["bytes"]
            && hash
                .finalize()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
                == text(&v["sha256"])?
            && id(&before) == id(&f.metadata().map_err(|_| "OriginalSourceStat")?)
            && id(&before)
                == id(&std::fs::symlink_metadata(path).map_err(|_| "OriginalSourceStat")?)
            && path.canonicalize().map_err(|_| "OriginalCanonicalSource")? == path,
        "OriginalSourceDrift",
    )
}
fn verifier() -> Result<()> {
    let mut input = std::io::stdin().lock();
    let p = frame(&mut input)?;
    let mut extra = [0u8];
    require(
        input.read(&mut extra).map_err(|_| "OriginalInputRead")? == 0,
        "VerifierTrailingInput",
    )?;
    deadline()?;
    closed(
        &p,
        &[
            "envelope",
            "request",
            "public_spki",
            "policy_sha256",
            "key_sha256",
            "now_ns",
            "expected_runtime",
        ],
    )?;
    file_pin(&p["expected_runtime"])?;
    require(
        std::env::current_exe()
            .map_err(|_| "OriginalVerifierExecutable")?
            .canonicalize()
            .map_err(|_| "OriginalVerifierExecutable")?
            == std::path::Path::new(text(&p["expected_runtime"]["path"])?),
        "OriginalVerifierExecutable",
    )?;
    let e = &p["envelope"];
    closed(e, &["schema", "public_spki", "signature", "verdict"])?;
    require(
        e["schema"] == "cigar.root-signed-observation-envelope.v1"
            && e["public_spki"] == p["public_spki"],
        "PinnedPublicKeyRequired",
    )?;
    let spki = b64(&e["public_spki"])?;
    let signature = b64(&e["signature"])?;
    require(
        spki.len() == 44
            && spki[..12] == PREFIX
            && sha(&spki) == digest(&p["key_sha256"])?
            && signature.len() == 64,
        "PinnedEd25519Key",
    )?;
    let v = &e["verdict"];
    closed(
        v,
        &[
            "schema",
            "scope",
            "acceptance_enabled",
            "request",
            "request_sha256",
            "policy_sha256",
            "key_sha256",
            "issued_ns",
            "expiry_ns",
        ],
    )?;
    require(
        v["schema"] == "cigar.root-signed-observation-verdict.v1"
            && v["scope"] == "signed-observation-only"
            && v["acceptance_enabled"] == false,
        "AcceptanceVerdictUnavailable",
    )?;
    request(&v["request"])?;
    request(&p["request"])?;
    require(
        v["request"] == p["request"]
            && text(&v["request_sha256"])? == sha(&canonical(&p["request"])?)
            && v["policy_sha256"] == p["policy_sha256"]
            && v["key_sha256"] == p["key_sha256"],
        "ExactPinnedRequestPolicy",
    )?;
    digest(&p["policy_sha256"])?;
    let raw: [u8; 32] = spki[12..].try_into().map_err(|_| "PinnedEd25519Key")?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| "PinnedEd25519Key")?;
    let sig = Signature::from_slice(&signature).map_err(|_| "InvalidOriginalSignature")?;
    key.verify_strict(&canonical(v)?, &sig)
        .map_err(|_| "InvalidOriginalSignature")?;
    let t = ns(&p["now_ns"])?;
    require(
        ns(&p["request"]["started_ns"])? <= ns(&v["issued_ns"])?
            && ns(&v["issued_ns"])? <= t
            && t < ns(&v["expiry_ns"])?
            && ns(&v["expiry_ns"])? <= ns(&p["request"]["expiry_ns"])?
            && t <= now()
            && now() < ns(&v["expiry_ns"])?,
        "OriginalSignedLeaseExpired",
    )?;
    deadline()?;
    emit(
        &json!({"schema":"cigar.root-signed-observation-verified.v1","scope":"signed-observation-only","acceptance_enabled":false,"request_sha256":v["request_sha256"],"policy_sha256":p["policy_sha256"],"key_sha256":p["key_sha256"]}),
    )
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let seconds = if args.get(1).is_some_and(|m| m == "--verify-v1") {
        5
    } else {
        30
    };
    ORIGINAL_END.store(
        now() + seconds * 1_000_000_000,
        std::sync::atomic::Ordering::Relaxed,
    );
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        eprintln!("OriginalBackendDeadline");
        std::process::exit(1);
    });
    let result = match args.as_slice() {
        [_, mode] if mode == "--issuer-v1" => issuer(),
        [_, mode] if mode == "--verify-v1" => verifier(),
        _ => Err("OriginalBackendCommand"),
    };
    if let Err(code) = result {
        eprintln!("{code}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc8032_empty_message() {
        let seed = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(
            key.verifying_key()
                .as_bytes()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let s = key.sign(b"");
        assert_eq!(
            s.to_bytes()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(key.verifying_key().verify_strict(b"tampered", &s).is_err());
    }
    #[test]
    fn duplicate_or_noncanonical_frames_refused() {
        ORIGINAL_END.store(u64::MAX, std::sync::atomic::Ordering::Relaxed);
        for b in [
            b"{\"a\":1,\"a\":1}\n".as_slice(),
            b"{\"b\":1,\"a\":2}\n",
            b"{\"a\":1.0}\n",
        ] {
            assert!(frame(&mut &b[..]).is_err());
        }
    }
    #[test]
    fn canonical_boundaries_refused() {
        for v in [
            json!("é"),
            json!("\n"),
            json!({"A":1}),
            json!({"a-b":1}),
            json!(9_007_199_254_740_992u64),
            json!("x".repeat(8193)),
            json!(vec![false; 8193]),
        ] {
            assert!(canonical(&v).is_err());
        }
        for v in [
            json!("0"),
            json!("01"),
            json!("9223372036854775808"),
            json!("10000000000000000000"),
        ] {
            assert!(ns(&v).is_err());
        }
        let mut deep = json!(true);
        for _ in 0..13 {
            deep = json!([deep]);
        }
        assert!(canonical(&deep).is_err());
        let keys = (0..65).map(|i| (format!("a{i}"), json!(0))).collect();
        assert!(canonical(&Value::Object(keys)).is_err());
    }
}
