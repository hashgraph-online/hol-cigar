"""Local diagnostics and a complete workflow; no HOL service or model provider."""

from __future__ import annotations

import argparse
import json
import sys

from cigar_sdk.context import LocalContextError, LocalContextGraph, get_local_context_capabilities
from cigar_sdk.examples.local_workflow import run_local_workflow


def main(argv: list[str] | None = None) -> int:
    operational_args = sys.argv[1:] if argv is None else argv
    if "--operational" in operational_args:
        from cigar_sdk.operational_doctor import operational_main
        return operational_main(operational_args)
    parser = argparse.ArgumentParser(prog="cigar-context", description=__doc__)
    parser.add_argument("command", choices=["doctor", "demo"])
    parser.add_argument("--json", action="store_true", help="emit a machine-readable result")
    parser.add_argument("--worker", help="explicit absolute trusted matching worker executable")
    parser.add_argument(
        "--read-only", action="store_true", help="doctor: inspect files/platform without starting a worker"
    )
    args = parser.parse_args(argv)
    if args.read_only and args.command != "doctor":
        parser.error("--read-only is available only for doctor")
    capabilities = get_local_context_capabilities(worker_path=args.worker)
    if args.read_only:
        report: dict[str, object] = {
            "schema": "cigar.local-diagnostics.v2",
            "status": "inspected" if capabilities["worker_available"] else "unavailable",
            "mode": "read-only",
            "capabilities": capabilities,
            "worker_handshake_verified": False,
            "compile_verified": False,
            "storage_opened": False,
        }
        print(json.dumps(report, indent=None if args.json else 2))
        return 0 if capabilities["worker_available"] else 1
    try:
        if args.command == "demo":
            print(json.dumps(run_local_workflow(worker_path=args.worker), indent=None if args.json else 2))
            return 0
        with LocalContextGraph("cigar-doctor", worker_path=args.worker, timeout=5.0) as graph:
            worker_capabilities = graph.capabilities()
            graph.upsert({"id": "doctor", "source": "cigar:doctor", "text": "Local context compilation works."})
            compiled = graph.compile({"required": ["doctor"], "allowed": ["doctor"], "max_tokens": 256})
            if graph.verify(compiled["snapshot"]) != compiled or compiled["snapshot"]["stats"]["rendered_tokens"] > 256:
                raise LocalContextError("Integrity")
            tokens = compiled["snapshot"]["stats"]["rendered_tokens"]
        report = {
            "schema": "cigar.local-diagnostics.v1",
            "status": "ready",
            "capabilities": capabilities,
            "worker_capabilities": worker_capabilities,
            "compile_verified": True,
            "rendered_tokens": tokens,
        }
        print(
            json.dumps(report)
            if args.json
            else f"CIGAR {capabilities['package_version']}: ready on {capabilities['platform']} "
            f"({capabilities['runtime']}).\n"
            f"Local compilation and snapshot verification passed ({tokens} tokens).\n"
            "No HOL service, account or API key is required."
        )
        return 0
    except LocalContextError as error:
        failure = {
            "schema": "cigar.local-diagnostics.v1",
            "status": "error",
            "capabilities": capabilities,
            "compile_verified": False,
            "error_code": error.code,
            "guidance": str(error),
        }
        print(
            json.dumps(failure)
            if args.json
            else f"CIGAR {capabilities['package_version']}: {error.code} on {capabilities['platform']}.\n{error}"
        )
        return 1
    except Exception:
        failure = {
            "schema": "cigar.local-diagnostics.v1",
            "status": "error",
            "capabilities": capabilities,
            "compile_verified": False,
            "error_code": "Internal",
            "guidance": "The local diagnostic failed unexpectedly.",
        }
        print(json.dumps(failure))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
