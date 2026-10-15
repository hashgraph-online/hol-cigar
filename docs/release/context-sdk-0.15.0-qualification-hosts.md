# CIGAR 0.15.0 qualification hosts

The release still needs dedicated endurance time and a larger volume for the full
durable-storage study. Functional package checks can continue on the current Mac.
These are execution prerequisites, not waived release requirements.

## Endurance reservation

The release plan requires separate studies on macOS ARM64 and Linux x86-64:

| Study | Required workload time | Process policy |
| --- | ---: | --- |
| Uninterrupted | 72 hours | Same worker and all twelve mixed-language clients throughout |
| Recovery | 24 hours | Separate run with the original 23 within-window hourly worker kills |

The macOS supervisor is prepared at
`CIGAR/releases/cigar-0.15.0-development/mac-5c-full-endurance-owner-proposal-10`.
Its synthetic controls passed; that does not establish endurance. Before launch,
record fresh guest/process state, reserve the host, stop only our enrolled VMs,
and resolve competing workloads without touching unrelated projects. Record AC
power, sleep prevention and clock/suspension observations. No global power-policy
change is necessary to prepare the run.

The proposed macOS studies reserve 24 GiB each for retained outputs, plus the
64 GiB free-space floor: 112 GiB for both retained studies and the floor. This is
separate from the much larger durable-storage requirement below. Preserve the
original 261,000/88,200-second outer limits, full workload durations and five-second
failure cleanup. Each study needs fresh admission; do not pool interrupted runs.

Linux can use an isolated x86-64 VM or host, with its actual virtualization profile
reported. The existing ARM-host emulation has not passed the required complete
qualification. Disclosing emulation does not relax the original thresholds.
Windows still needs its own sustained and storage-fault qualification. Installed
compatibility and bounded load checks remain required for all seven native targets.

## Durable-study volume

The current complete study requires **2,151,019,446,272 bytes free on one volume**
before additional pressure allocation. Retain its full original matrix, data sizes,
copies, reservations and free-space policy. Two smaller volumes are not a substitute
for this registered single-volume requirement.

Read-only `df -k` observation on October 15, 2026:

| Volume | Total filesystem bytes | Available bytes |
| --- | ---: | ---: |
| Main data volume | 3,996,329,328,640 | 189,384,294,400 |
| BlackThread_3 | 2,000,189,177,856 | 1,994,795,016,192 |
| BlackThread_4 | 2,000,189,177,856 | 1,872,448,937,984 |

Both external filesystems are smaller in total than the required free space.
Cleanup therefore cannot make either one qualify. Provide a volume or isolated
test host with sufficient free capacity; a larger device still needs the exact
study preflight, including any additional pressure allocation. Do not resize disks,
delete retained resources or reduce the study to work around this requirement.

Historical evidence transferred to BlackThread_3 must remain mounted at its
recorded paths. The earlier storage-maintenance manifests describe the completed
cleanup and verified transfers. No additional deletion or transfer was performed
for this capacity observation.

## Decisions pending

The operator has been asked whether this Mac can be reserved for the 72-hour
study followed by the separate recovery study, and for a qualifying storage mount
or host. Neither unanswered question is admission to launch. Continue independent
functional qualification while those resources are unresolved.
