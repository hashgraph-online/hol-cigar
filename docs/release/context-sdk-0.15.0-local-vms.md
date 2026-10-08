# Local VMs for CIGAR 0.15.0 qualification

The maintainer authorized local VMs for release qualification. On October 7,
2026, ROOT created an owner-private workspace at
`/Volumes/BlackThread_4/cigar-0.15.0-qualification`. Existing VMs, other projects
and the signed 0.14.0 distributions remain untouched. These are synthetic
bootstrap environments. Their creation does not pass a release gate.

| Guest | Current evidence | Private Lima home | Instance |
| --- | --- | --- | --- |
| macOS ARM64 | Four installed development workflows audited; now stopped with raw evidence preserved | `.../lima-02` | `cigar015-macos01` |
| Linux x86-64 | Boot completed; SSH reports Linux 6.8.0-142-generic, x86_64 | `.../lin` | `lin01` |
| Windows x86-64 | Stopped; earlier corrected start and authenticated basic command passed; toolchain installation/platform qualification pending | `.../win` | `win01` |

The table abbreviates only the common workspace prefix. Every executable command
must use its full path. macOS uses Apple's Virtualization framework; Linux uses
QEMU x86-64 emulation on the ARM64 host. Record that emulation in every result;
it does not establish native x86-64 hardware performance. The initial allocation
is four virtual CPUs, 8 GiB RAM and a 48 GiB system disk per guest, with at most
two new guests running together. Host mounts, SSH agent forwarding, imported
host SSH keys, containerd and guest agents are disabled. Bootstrap networking
is available; test egress and final isolation need separate admission.

Windows display recovery changed only `video.display` from `none` to `default`
through the public Lima edit command. Exact config readback, stopped status and
unchanged disk/installation-marker metadata are independently verified in
`windows-graphics-edit-plan-04/root-edit-audit-01.json`. The preceding stop
timeout and edit failures remain retained. Linux installed04 and its complete
raw/quiescence audit finished; the workflow failed its300s actor deadline.
Windows start02 subsequently failed with original child99553 exiting1/reaped.
The maintainer authorized only the exact2,892-byte start02 diagnostic log;
credential-redacted inspection showed QEMU terminated by inherited4MiB
RLIMIT_FSIZE intended to cap the collector log. The reviewed successor passed
four exact-function synthetic cases and independent ROOT input/receipt audit.
Fresh admission confirmed stopped state and unchanged config/marker/disk;
corrected start03 `073eb2/session20479` ended `dce06d`, exit0, original child
34337 reaped/cleanup complete. Independent public and QMP observations confirm
Running34339/34366, owned identities and no installer media. Config and disk/
marker identity remain exact; active disk bytes/mtime and marker mtime changed
after start as observed. ROOT audit SHA256
`60a1b88081f3567c1123e65ee2aa040e0ead9e32def3ac5faa056a1129c23cbe`
is in `windows-graphics-start-plan-03/root-start-audit-01.json`. Its1,980-byte
private output remains unread. The collector caps streamed output without
imposing that limit on VM disk writes. Other private logs/secrets remain unread.
Neither the marker nor graphics configuration proves installation or SSH.

The PowerShell OS/architecture query failed its unchanged60s deadline; original
limactl42282 was killed/reaped, and both retained streams are empty. A distinct
unauthenticated public banner check confirms OpenSSH_for_Windows_10.0 is
accepting connections on the owned loopback forward. Basic cmd.exe version
query04 `9cb3f4/session46445` ended `363f3f`, exit0, original limactl48681
reaped. Strict public output reports Windows10.0.26100.32230 and proves basic
authenticated remote command execution. ROOT audit SHA256
`4f2f6c9516cd4d7b6e3a42b009beb13caf2980e796d176796bd18c5d0b69a2cb`
is in `windows-ssh-readiness-plan-04/root-probe-audit-01.json`. Architecture,
toolchains, native/SDK/endurance/full platform readiness remain unqualified;
the earlier PowerShell probe remains failed. No original probe is still live.

## Inspect the newly owned guests

Read `~/.hol-support/SAFETY.md` first. These commands select only the new private
Lima homes and retain the host's original `HOME` setting. Do not add
`--preserve-env` or use the default Lima home.

```sh
/usr/bin/env LIMA_HOME=/Volumes/BlackThread_4/cigar-0.15.0-qualification/lima-02 /opt/homebrew/bin/limactl --yes shell --workdir / cigar015-macos01 /usr/bin/sw_vers
/usr/bin/env LIMA_HOME=/Volumes/BlackThread_4/cigar-0.15.0-qualification/lin /opt/homebrew/bin/limactl --yes shell --workdir / lin01 /usr/bin/uname -srm
```

Do not read generated guest password files or existing credential stores. Keep
the downloaded images and original failure records. Stop or restart a guest
only through a separately recorded, bounded action selecting its exact private
Lima home and instance; interruption invalidates an uninterrupted study.

## Retained bootstrap evidence

All paths below are relative to the development evidence directory,
`/Users/construct/Documents/projects/cigar-project/CIGAR/releases/cigar-0.15.0-development`.

- `local-qualification-vm-setup-01`: original frozen image plan. The Apple image
  passed its pinned digest; the historical Ubuntu URL redirected to HTTP and
  the HTTPS-only downloader refused it.
- `local-qualification-vm-setup-02`: the official Ubuntu archive connection
  reset; its partial image and failed receipt remain retained.
- `local-qualification-vm-setup-03`: replacement Ubuntu image passed the digest
  from the independently fetched official `SHA256SUMS` file.
- `local-qualification-vm-start-01` through `-05`: original validation/startup
  attempts, including missing original `HOME`, the Linux UNIX socket path limit
  and the copied read-only guest disk permission. No guard was disabled.
- `local-qualification-vm-start-03/result.json`: original successful macOS start,
  private control-process terminal and log bindings.
- `local-qualification-vm-recovery-01/result.json`: successful Linux recovery.
  ROOT verified that the newly created stopped guest disk was a separate file
  with the original image bytes, granted owner-write on that disk only, resized
  it to the registered 48 GiB and started it. The source image remains read-only.
- `local-qualification-vm-setup-04`: Windows media preparation. The Microsoft
  ISO download completed over the exact official HTTPS redirect, but its
  observed SHA-256 did not equal the candidate digest inferred from the HTTP
  ETag. That inference was incorrect; the failed digest receipt remains failed.
  Keep the downloaded ISO pending a separate provenance/admission review. The
  VirtIO ISO passed the digest pinned in the installed Lima template. Neither
  media receipt authorizes Windows execution or establishes a publisher signature.
- `local-qualification-toolchains-01`: exact Python 3.14.7 standalone and Node
  24.19.0 macOS ARM64/Linux x86-64 archives passed their registered digests. Python
  digests came from immutable upstream asset metadata; Node digests came from
  its official HTTPS checksum file. Both guests now have private Python and
  Node runtime directories. Complete archive-to-file inventories passed as
  described below; compiler/dependency and final toolchain admission remain
  pending.

## Installed public runtimes

The guest directories are `/Users/construct.guest/cigar-runtime-01` on macOS and
`/home/construct.guest/cigar-runtime-01` on Linux. Exact archive checksums were
verified again after SCP transfer, before extraction. No host filesystem is
mounted into either guest. Python reports 3.14.7; Node reports v24.19.0.

`linux-guest-runtime-inventory-01.json`, SHA-256
`9cc783058cf255c037fff6df608eea6f90eb9bc6962437b05de5a21ff136fc5e`,
records 10,348 members with exact archive file bodies, modes and symbolic-link
targets. Its original guest process completed successfully. Linux's
case-sensitive filesystem preserves the upstream Python terminfo names that
caused the earlier host staging attempt to refuse 25 case collisions. The
failed host stage remains failed.

This is an archive-member inventory, not a complete runtime-root inventory. The
original helper explicitly permits directories absent from the tar archives.
Diagnostic window03 wrongly treated those10,348 rows as complete root membership
and refused before actor execution. ROOT's independent complete diff/audit found
203 implicit directories and four known archive/helper/inventory files, while
every historical archive member and all five other frozen roots matched. The
prospective full runtime inventory has10,555 members. Newly observed directory
modes cannot be asserted as historical facts. Preserve the failed window03;
require a separately frozen corrected plan and full fresh pre/post comparison.

`macos-guest-runtime-inventory-02.json`, SHA-256
`35ae3cb50d0c13a4706dc0f5ffbb68583557813fd7ce356ae273bd26a5f4cfe4`,
records 7,477 members with exact file bodies and symbolic-link targets. The
first inventory refused exact mode equality: macOS tar applied umask 0022,
removing group-write permissions from Python's 1,689 regular files. The
successor explicitly requires archive modes with group/other write removed,
inside a private 0700 parent. Files were not repaired or silently relabelled;
the original refusal and successor admission remain retained.

Both inventories include the actual running Python kernel executable and its
hash. These are bootstrap observations only. They do not establish final SDK
compatibility, performance, endorsement of upstream signatures or endurance.

Both guests now also contain `/.../cigar-rust-01/toolchain`, under their same
guest-home prefix. The exact Rust 1.92.0 official channel manifest and its HTTPS
checksum were retained. Ten component archives (compiler, Cargo, standard
library, Clippy and rustfmt for each architecture) passed their manifest hashes.
`local-qualification-rust-downloads-01/root-audit.json` records every original
download and file identity. Publisher GPG-signature verification remains pending.

The reviewed component-manifest script populated fresh private sysroots without
executing a vendor installer or writing a system prefix. Complete inventories
retain 128 Linux files (629,288,854 bytes) and 126 macOS files (545,915,234 bytes),
with exact upstream file bodies and group/other write removed. The actual guest
compiler and Cargo commands report 1.92.0; compiler output identifies LLVM
21.1.3 and the expected target architecture. See
`rust-guest-bootstrap-root-audit-01.json`; this is setup evidence only.

`local-linux-compiler-setup-01` records the bounded installation from signed
Ubuntu metadata, all original terminals/logs and the complete package inventory.
Pinned build-essential 12.10ubuntu1 and pkg-config 1.8.1-2build1 added 45 packages,
with no upgrades or removals. GCC reports 13.3.0. The macOS guest does not yet have
an Apple compiler SDK selected. Linux has completed the development build below;
final distribution and platform qualification remain pending.

## Completed Linux development build

An isolated `/home/construct.guest/cigar-native-01` workspace contains 606
committed Rust/source files at `d02311b5f54f9785411da6d91da8e908745c894c`
and 6,653 previously registered public Cargo registry files. The archive staging
script verified every member/body and complete membership in 44.559s, without
running vendor installers. ROOT independently matched the guest inventory to
the original committed archive and dependency records. Source archive SHA256
`81f6cffe004b3922b65a20179483a0218fa41624a0af8881f1a0a113cbcb0b19`;
registry archive `3e3ed1b5b78d5c97db395456787b85e09a5b5a478b8140852f9703f5cd50856d`;
stage review `4fef5f548d85b1c29675be58ee5d147d011969389d9b9e05c57cb6c09ec82b70`.

`linux-native-build-01/plan.json` SHA256
`acd5a8bbc0342e19bfe15d2774b6907d07e1cd83a45f55df3d69be13c5b9ae2b`
admits a debug ordinary-worker build using pinned Rust 1.92/GCC, offline locked
Cargo, one job, fresh target/tmp directories and original private process groups.
The Cargo deadline is 3,600s; guest/host outer bounds are separately recorded.
This is development construction on an emulated x86-64 guest, not a native
hardware performance measurement or final distribution qualification.

Original host runner 7514f4/session38597 was running when the server restarted.
Its recovery poll reported Unknown process id; no host build-result.json or
guest worker-build-result.json was available at that observation. The guest's
original Cargo PID 2529 remained alive. That observation remains retained in
`linux-native-build-01/host-session-recovery-01.json`.

The original collectors subsequently completed without a rebuild. The retained
host private child returned 0 with complete cleanup. Its terminal file and the
guest collector record all four original compiler/version/build commands with
return code 0, complete cleanup, source and Rust sysroot stability checks, and
exact log hashes. Cargo reports a successful debug build in 20m 26s; the whole
guest collector took 1,263.471s. The unavailable outer app handle was not
reconstructed or substituted for an observed terminal.

`linux-native-build-01/root-terminal-audit-01.json`, SHA-256
`0e3cce282196b3e3214e5930e1f1fc19fa3d3f42e113459dd094d400bb9c3e87`,
independently verifies both original collector records, all logs, complete
606/6,653-file staging correspondence, unchanged input archives and the copied
worker body. The retained ELF64 little-endian x86-64 worker is
`linux-native-build-01/collected-01/cigar-context-worker`: 80,517,880 bytes,
mode 0755, SHA-256
`d9e08d4dc8643998424449bd1057812461d44a7b23d9d420a4a3931c1a9fcd37`.
This debug worker has not run an installed SDK journey. It remains an emulated
Linux development artifact, with no platform, numerical, endurance or release
qualification claim.

The original bounded `readelf --version-info --wide` observation completed with
return code 0 and complete cleanup. Its retained ELF references require GLIBC
versions through **2.34**. `linux-native-build-01/root-abi-audit-01.json`, SHA-256
`a27629c71d58ffeb278f7f7759100fece4a980816cf802daf3b36de7a046df8d`,
joins that original observation to the audited worker body. These bytes must
not be packaged with the public `manylinux_2_28_x86_64` tag. Use an explicitly
bound worker with an SDK-only development package, or separately review an
honest development tag. The published platform inventory remains unchanged.
Final GNU qualification needs a pinned GLIBC 2.28-compatible build/sysroot,
complete ELF dependency checks, and execution on the claimed floor platform.

## Qualification still required

Current October7 checkpoint: corrected Windows start03 and basic cmd SSH query04
have completed successfully with independent ROOT audits. Windows reports
10.0.26100.32230 and AMD64. The original bootstrap, PowerShell timeouts and
malformed inventory query remain failed historical observations below.
Architecture audit `windows-architecture-query-01/root-probe-audit-01.json`
SHA256 `aa7d42ae800ed643e2c993e65e0ac7e2ce9e63824661525d4d163b1e2a74b91f`
joins original child19831 exit0/reaped to exact public output and15 stable pins.
No private stderr or additional private diagnostic log was read.

Seven Windows archives now exist,0400, in the owned external `toolchains`
directory: full Python3.14.7 amd64, Node24.19.0 win-x64 and Rust1.92.0 MSVC
compiler/Cargo/standard-library/Clippy/rustfmt. Complete ROOT archive audit
`windows-runtime-downloads-01/root-archive-audit-01.json` SHA256
`6cafd58f060e4abd6d4a02b2cbdcb0aad7a999a26aa7ec8d9dccd4b428ec5828`
verified all original downloads, exact archive hashes and5,428 member bodies/
867,514,946 expanded bytes. Publisher signatures remain unverified; no guest
extraction, runtime installation or native build has occurred. The Windows
MSVC target additionally needs the Microsoft C++ compiler and Windows SDK.
Installed runtime/compiler qualification and final SDK journeys remain pending.
The isolated guest-home destination is now independently observed as
`C:\Users\construct` by a strict single-variable public query. Original
`adb79b/session51819` -> `1ca496`, exit0, and ROOT audit
`windows-profile-query-01/root-probe-audit-01.json` SHA256
`47687e123dcd21c21677e99aaa3b58662342615610137e4c078ab3c712266732`
verify original child42528 exit0/reaped and17 stable pins. No environment dump
or guest writes occurred.

Windows Server 2025 evaluation bootstrap now uses the isolated `win` Lima home
and `win01`, with the same 4CPU/8GiB/48GiB allocation. ROOT validated the exact
configuration and fresh media hashes in
`windows-local-vm-bootstrap-prereview-01/prereview.json`. The original start
collector `46a377/session4962` ended `19e312`, exit1, with cleanup complete.
Public status observation `4e4120`, exit0, reports win01 still Running; neither
installation nor SSH readiness is verified. The terminal metadata is retained in
`root-boot-terminal-audit-01.json`. Do not reconstruct the finished handle.
Its private log remains preserved and unread. Never read generated passwords, keys,
cidata or transcripts. A Running state does not prove installation completion.
The later original60s public version/SSH probe also failed with full collector
cleanup. No version or SSH result was obtained. Lima's screenshot command was
unsupported for QEMU; direct QMP name/status succeeded, but screendump reported
no graphics console. No image was captured. A graphics-only recovery proposal
is unexecuted: fresh original process/config/disk/empty completion-marker checks
must precede separately bounded stop/edit/start. The marker controls Lima's
installer-media branch; it is not installation evidence. Refuse restart if it
changes or disappears, since replaying unattended installation can wipe disk0.
Preserve the original config, disk and failed bootstrap/probe records; never
infer failure causality or platform qualification from the graphics observation.
The owned Mac was stopped only after its full raw receiver audit; Linux remains
running. Neither this bootstrap nor the Mac development workflow is final
supported-platform or endurance qualification.

Freeze and verify guest runtime, compiler, dependency, native build and installed
SDK bytes. Admit the actual OS process executable and birth identity, kernel
boot identity, clocks, telemetry, storage capacity, egress and host contention.
The framework Python launcher and the actual macOS Python application are
different executable files: ROOT's `runtime-kernel-observation-01` and `-02`
retain the original live-kernel observations and direct-application/venv chain.
Use the prospectively bound actual executable; preserve strict mismatch refusal.

Complete all numerical, authority, exact-artifact and supported-platform checks
in the [release plan](../proposals/context-sdk-0.15.0-release-plan.md), including
separate final-build 72-hour uninterrupted and 24-hour recovery studies. Never
pool interrupted runs or use boot success as endurance evidence. The maintainer
waived only the unfamiliar-developer trial for this release; automated clean
installation and application journeys remain required.

Latest Windows archive-tool observation: tar-path query01 original
`ec6e1b/session9650` -> `e660bf`, exit0, reports only
`C:\Windows\System32\tar.exe`. ROOT audit `207f7c`, exit0, checks18pins and
original child51385 exit0/reaped. Audit SHA256
`c29b719a259cf5cc01cc7d05c383950751454b90bbc8ccbb910827b05defb9ae`.
Extractor hash/version/signature remain pending; no extraction/install ran.
Private stderr is0bytes by metadata and unread. Preserve every failed public
probe and original start record alongside this successful path observation.
