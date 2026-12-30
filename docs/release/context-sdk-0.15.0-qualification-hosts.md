# CIGAR 0.15.0 qualification hosts

The release needs dedicated endurance time and two isolated, writable test
mounts. The December 28 sizing rehearsal fits the existing backing capacity
under the explicit v7 storage contract. A capacity estimate cannot reserve a
host or establish exclusive access to its devices.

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

## Durable study on existing storage

The earlier 2,151,019,446,272-byte estimate added retained copies, live stores
and 220 GiB of headroom at the 64 MiB default checkpoint limit. The execution
controller explicitly requires the evidence and pressure mounts to have different
device IDs. It also checks the full remaining growth reserve again during the run.

Use the existing [combined storage contract](../../benchmarks/durable_acceptance_checkpoint_contract.py)
for a **fresh** specification v3 and execution registration v7. Set a 12 MiB
checkpoint cap and 25,231,360-byte database cap for the 0.14.0 control and the
0.15.0 treatment in Python and Node. The compactor must use the same checkpoint
cap. Product defaults and prior registrations stay unchanged. Scope resulting
measurements to those explicit limits. A cap refusal fails the run.

Run the read-only planner on the proposed backing filesystems.

```sh
python3 -I -B benchmarks/durable_capacity.py \
  --artifacts /Volumes/BlackThread_4 --stores /Volumes/BlackThread_3
```

The planner retains all 256 cases, 45 database copies per case, the full
auxiliary allowance, both live stores and their journals. It budgets each
growth amount twice to allow for the repeated checks and reserves 220 GiB
on each device. The pressure allowance is an upper bound of 99,936 chunks
of 4 MiB. Pass `--pressure-bytes` to test the actual registered allocation.
The controller still enforces sample counts, time and free-space bands.

| Backing volume and role | Free bytes observed December 28 | Required bytes | Margin |
| --- | ---: | ---: | ---: |
| BlackThread_4 for retained copies | 1,487,594,844,160 | 1,209,494,667,264 | 278,100,176,896 |
| BlackThread_3 for live stores and pressure | 1,222,061,748,224 | 719,977,447,424 | 502,084,300,800 |

The local storage rehearsal ran both native persistence implementations on
100, 1,000, 5,000 and 10,000 documents. Both update shapes completed all 38
mutations per fixture and preserved the expected revision after reopening.
The largest database sizes observed after commits were 1,912,832 bytes for
0.14.0 checkpoints and 2,256,896 bytes for 0.15.0 rows. This sizing check
omitted the concurrent readers, timed compaction, pressure and independent
replay required for performance qualification.

## Admission still required

The observed backing volumes contain retained work. Keep historical evidence
at its recorded paths. Use separately isolated, owned test mounts with
reviewed device and ownership evidence. Never mark a shared drive exclusive or
run the pressure allocator there. The planner emits partial specification
fields for review. It cannot create a mount, grant write access, issue a
reservation or authorize a process. Register the exact pressure allocation,
free-space band, worker, artifacts, compactor and fresh host evidence before
execution. The independent child authentication requirement still applies.
