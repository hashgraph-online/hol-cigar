"""Prepare the pinned tokenizer wheel and its manifest for offline CI contracts."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from build_python_sdk_artifacts import _validate_wheel_record
from release_lib import reject_evidence_directory

WHEELS = {
    "tiktoken-0.12.0-cp314-cp314-macosx_11_0_arm64.whl": "da900aa0ad52247d8794e307d6446bd3cdea8e192769b56276695d34d2c9aa88",
    "tiktoken-0.12.0-cp314-cp314-manylinux_2_28_x86_64.whl": "d186a5c60c6a0213f04a7a802264083dea1bbde92a2d4c7069e1a56630aef830",
}


def prepare(wheel: Path, output: Path) -> None:
    with wheel.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != WHEELS.get(wheel.name):
            raise ValueError("Unrecognized tokenizer wheel")
        with ZipFile(stream) as archive:
            members = [member for member in archive.infolist() if not member.is_dir()]
            payloads = {member.filename: archive.read(member) for member in members}
    if len(payloads) != len(members):
        raise ValueError("Duplicate tokenizer wheel member")
    _validate_wheel_record(payloads, "tiktoken-0.12.0.dist-info/RECORD")

    output.mkdir(mode=0o700)
    root = output.resolve(strict=True) / "implementation"
    root.mkdir(mode=0o700)
    files = []
    for name, body in sorted(payloads.items()):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        files.append(
            {
                "path": str(path),
                "bytes": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )
    manifest = {
        "schema": "cigar.openai-ordinary-counter-implementation.v1",
        "implementation": "openai/tiktoken",
        "version": "0.12.0",
        "root": str(root),
        "files": files,
    }
    (output / "manifest.json").write_text(json.dumps(manifest) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--evidence-dir", type=Path, help="inapplicable to CI fixtures")
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "benchmark tokenizer preparation")
    prepare(args.wheel, args.output)
