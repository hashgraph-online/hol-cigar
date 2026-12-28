"""Replay the installed mixed, storage and telemetry journals under one candidate pin."""

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import telemetry_installed_replay as telemetry
import windows_endurance_replay as endurance
from qualification_artifacts import DARWIN, WINDOWS, arguments, digest, require


def join(mixed, baseline, enabled, diagnostic):
    require(mixed["diagnostic"] is diagnostic and baseline["kind"] == "feasibility"
            and enabled["kind"] == ("functional" if diagnostic else "study")
            and baseline["plan_sha256"] == enabled["plan_sha256"], "mixed study types or plans")
    left, right = mixed["binding"], enabled["binding"]
    require(baseline["binding"] == right and right["target"] == DARWIN
            and all(left[key] == right[key] for key in (
                "candidate_sha256", "source_commit", "tree", "source_archive_sha256"
            )) and left["archives"]["node"] == right["archives"]["node"]
            and left["members_sha256"]["node"] == right["members_sha256"]["node"],
            "different release candidates or npm payloads")
    if not diagnostic:
        require(left["target"] == WINDOWS and mixed["faults"]["windows_matrix"] is True
                and mixed["faults"]["disk_full"] is True, "missing Windows storage qualification")
    return {
        "schema": "cigar.installed-qualification-replay.v1",
        "diagnostic": diagnostic,
        "mixed": mixed,
        "baseline": baseline,
        "telemetry": enabled,
        "checks_passed": not diagnostic and mixed["windows_checks_passed"] and enabled["paired_checks_passed"],
        "host_and_attempt_audit_required": True,
        "release_qualified": False,
    }


def replay(args):
    mixed = endurance.replay(args)

    def review(kind):
        return telemetry.review(SimpleNamespace(
            kind=kind, candidate=args.candidate, candidate_sha256=args.candidate_sha256, commit=args.commit,
            plan=args.telemetry_plan, plan_sha256=args.telemetry_plan_sha256,
        ))

    baseline = review("feasibility")
    enabled = review("functional" if args.diagnostic else "study")
    return join(mixed, baseline, enabled, args.diagnostic)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--faults", type=Path, required=True)
    parser.add_argument("--fault-plan-sha256", required=True)
    parser.add_argument("--telemetry-plan", type=Path, required=True)
    parser.add_argument("--telemetry-plan-sha256", required=True)
    parser.add_argument("--diagnostic", action="store_true", help="Review unpaired diagnostics only")
    args = parser.parse_args()
    result = replay(args)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, sort_keys=True, indent=2, allow_nan=False)
    print(json.dumps({"diagnostic": args.diagnostic, "checks_passed": result["checks_passed"],
                      "sha256": digest(args.output)}))
    raise SystemExit(0 if args.diagnostic or result["checks_passed"] else 1)
