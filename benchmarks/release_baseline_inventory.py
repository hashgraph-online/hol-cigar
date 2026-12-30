"""Read-only comparison of installed 0.14.0 SDK files against retained archives."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(files, installed):
    checked = 0
    differences = []
    for name, content in files:
        checked += 1
        path = installed / name
        if not path.is_file() or digest(path.read_bytes()) != digest(content):
            differences.append(name)
    return {"checked_files": checked, "differences": differences, "match": checked > 0 and not differences}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--node-installed", type=Path, required=True)
    parser.add_argument("--python-installed", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not all(path.is_absolute() for path in vars(args).values()):
        parser.error("absolute paths required")
    wheel = args.archives / "hol_cigar-0.14.0-py3-none-macosx_11_0_arm64.whl"
    node = args.archives / "hol-org-cigar-0.14.0.tgz"
    with zipfile.ZipFile(wheel) as archive:
        python_result = compare(((name.removeprefix("cigar_sdk/"), archive.read(name))
                                 for name in archive.namelist() if name.startswith("cigar_sdk/")
                                 and not name.endswith("/")), args.python_installed)
    with tarfile.open(node, "r:gz") as archive:
        node_result = compare(((member.name.removeprefix("package/"), archive.extractfile(member).read())
                               for member in archive.getmembers() if member.isfile()
                               and member.name.startswith("package/")), args.node_installed)
    root = Path(__file__).resolve().parents[1]
    changes = subprocess.check_output(["git", "diff", "--name-status", "v0.14.0", "fa2f4690"], cwd=root, text=True)
    report = {"schema": "cigar.release-baseline-inventory.v1",
              "archives": {wheel.name: digest(wheel.read_bytes()), node.name: digest(node.read_bytes())},
              "python": python_result, "node": node_result, "post_tag_changes": changes.splitlines(),
              "baseline_tag": "v0.14.0", "branch_base": "fa2f4690cfb573d1a6cab6ec9544b18599e22baa"}
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "inventory.json").write_text(json.dumps(report, indent=2) + "\n")
    if not python_result["match"] or not node_result["match"]:
        raise SystemExit("installed files differ from archived baseline; preserve report and investigate")


if __name__ == "__main__":
    main()
