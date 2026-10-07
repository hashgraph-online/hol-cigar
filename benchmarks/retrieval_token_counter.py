"""Offline OpenAI ordinary-token counter; no CIGAR SDK or registry lookup.

The response identifies the compatible target. It does not establish CIGAR
native parity, publisher authentication, or retrieval qualification.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, cast

TARGET = "o200k_base.tiktoken-rs-0.12.0.ordinary"
VERSION = "0.12.0"
VOCABULARY_SHA256 = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
MAX_REQUEST = 4 * 1024**2
MAX_FILE = 64 * 1024**2
# The o200k pattern below is from OpenAI tiktoken 0.12.0 openai_public.py.
# This notice applies to that reused pattern; the project remains Apache-2.0.
# MIT License
# Copyright (c) 2022 OpenAI, Shantanu Jain
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
PATTERN = "|".join([
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?",
    r"\p{N}{1,3}", r" ?[^\s\p{L}\p{N}]+[\r\n/]*", r"\s*[\r\n]+", r"\s+(?!\S)", r"\s+",
])


def require(condition: bool, code: str) -> None:
    if not condition:
        raise ValueError(code)


def closed(value: Any, fields: set[str]) -> dict[str, Any]:
    require(type(value) is dict and set(value) == fields, "ClosedCounterRecordRequired")
    return cast(dict[str, Any], value)


def decode(body: bytes, maximum: int = MAX_REQUEST) -> Any:
    require(len(body) <= maximum, "CounterInputBound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "DuplicateCounterKey")
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise ValueError("FiniteCounterJsonRequired")

    return json.loads(body.decode("utf-8", errors="strict"), object_pairs_hook=pairs, parse_constant=constant)


def descriptor(value: Any) -> dict[str, Any]:
    record = closed(value, {"path", "sha256", "bytes"})
    require(type(record["path"]) is str and type(record["sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is not None
            and type(record["bytes"]) is int and 0 <= record["bytes"] <= MAX_FILE, "CounterFileBinding")
    path = Path(record["path"])
    require(path.is_absolute() and path.resolve(strict=True) == path, "CanonicalCounterFile")
    require(not any(part in {".aws", ".ssh", ".git", ".codex", ".agents", "credentials", "secrets"}
                    or part.startswith(".env") for part in path.parts), "ProtectedCounterPath")
    return record


def read_bound(record: dict[str, Any]) -> bytes:
    path = Path(record["path"])
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size == record["bytes"], "CounterRegularFileRequired")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns),
                "CounterInputIdentityChanged")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(record["bytes"] + 1)
        after = path.lstat()
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                and len(body) == record["bytes"]
                and hashlib.sha256(body).hexdigest() == record["sha256"], "CounterInputChanged")
        return body
    finally:
        os.close(fd)


def read_manifest(path: Path) -> bytes:
    require(path.is_absolute() and path.resolve(strict=True) == path, "CanonicalCounterManifest")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= 65536, "CounterManifestBound")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        opened = os.fstat(fd)
        identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        require(identity == (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns),
                "CounterManifestChanged")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            body = stream.read(65537)
        after = path.lstat()
        require(identity == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                and len(body) == before.st_size and len(body) <= 65536, "CounterManifestChanged")
        return body
    finally:
        os.close(fd)


def admit_request(body: bytes) -> tuple[str, dict[str, Any]]:
    request = closed(decode(body), {"schema", "mode", "text", "vocabulary"})
    require(request["schema"] == "cigar.retrieval-token-request.v1" and request["mode"] == "ordinary",
            "OrdinaryCounterRequestRequired")
    require(type(request["text"]) is str, "CounterTextRequired")
    text = cast(str, request["text"])
    require(not any(0xD800 <= ord(char) <= 0xDFFF for char in text), "CounterSurrogateRefused")
    require(len(text.encode("utf-8")) <= MAX_REQUEST, "CounterTextBound")
    vocabulary = descriptor(request["vocabulary"])
    require(vocabulary["sha256"] == VOCABULARY_SHA256 and vocabulary["bytes"] == 3613922,
            "PinnedO200kVocabularyRequired")
    return text, vocabulary


def ranks(body: bytes) -> dict[bytes, int]:
    require(hashlib.sha256(body).hexdigest() == VOCABULARY_SHA256, "PinnedO200kVocabularyRequired")
    result: dict[bytes, int] = {}
    seen: set[int] = set()
    lines = body.splitlines()
    require(len(lines) == 199998, "O200kRankCount")
    for line in lines:
        fields = line.split(b" ")
        require(len(fields) == 2 and re.fullmatch(rb"0|[1-9][0-9]{0,5}", fields[1]) is not None,
                "O200kRankEncoding")
        token = base64.b64decode(fields[0], validate=True)
        rank = int(fields[1])
        require(bool(token) and token not in result and rank not in seen and rank < 199998, "O200kRankUniqueness")
        result[token] = rank
        seen.add(rank)
    require(seen == set(range(199998)), "O200kRankCoverage")
    return result


def admit_implementation(body: bytes) -> tuple[Path, list[dict[str, Any]]]:
    manifest = closed(decode(body, 65536), {"schema", "implementation", "version", "root", "files"})
    require(manifest["schema"] == "cigar.openai-ordinary-counter-implementation.v1"
            and manifest["implementation"] == "openai/tiktoken" and manifest["version"] == VERSION,
            "PinnedOpenAIImplementationRequired")
    require(type(manifest["root"]) is str and type(manifest["files"]) is list
            and 0 < len(manifest["files"]) <= 64, "CounterImplementationBound")
    root = Path(manifest["root"])
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "CanonicalCounterRoot")
    files = [descriptor(record) for record in manifest["files"]]
    declared = {Path(record["path"]) for record in files}
    require(len(declared) == len(files) and all(path.is_relative_to(root) for path in declared),
            "CounterImplementationMembership")
    actual: set[Path] = set()
    entries = 0
    for path in root.rglob("*"):
        entries += 1
        require(entries <= 128 and not path.is_symlink(), "CounterImplementationBound")
        if path.is_file():
            actual.add(path)
        else:
            require(path.is_dir(), "CounterImplementationRegularFiles")
    require(actual == declared and root / "tiktoken/__init__.py" in declared
            and root / "tiktoken/core.py" in declared and (root / "tiktoken_ext").is_dir(),
            "CounterImplementationMembership")
    for record in files:
        read_bound(record)
    return root, files


def count(body: bytes, implementation_body: bytes) -> dict[str, Any]:
    text, vocabulary = admit_request(body)
    root, files = admit_implementation(implementation_body)
    mergeable = ranks(read_bound(vocabulary))
    require(not any(name == "tiktoken" or name.startswith("tiktoken.") or name == "tiktoken_ext"
                    or name.startswith("tiktoken_ext.") for name in sys.modules), "AmbientTokenizerModuleRefused")
    sys.path.insert(0, str(root))
    try:
        package = importlib.import_module("tiktoken")
        require(package.__version__ == VERSION, "PinnedOpenAIVersionRequired")
        declared = {str(Path(record["path"])) for record in files}
        for name, module in list(sys.modules.items()):
            if name == "tiktoken" or name.startswith("tiktoken."):
                require(type(getattr(module, "__file__", None)) is str
                        and str(Path(cast(str, module.__file__)).resolve()) in declared, "TokenizerModuleOrigin")
            elif name == "tiktoken_ext":
                require(list(module.__path__) == [str(root / "tiktoken_ext")], "TokenizerNamespaceOrigin")
        encoding = package.Encoding(name="o200k_base", pat_str=PATTERN, mergeable_ranks=mergeable,
                                    special_tokens={"<|endoftext|>": 199999, "<|endofprompt|>": 200018})
        tokens = encoding.encode_ordinary(text)
        require(type(tokens) is list and all(type(token) is int and 0 <= token <= 200018 for token in tokens),
                "PlainOrdinaryTokensRequired")
        for record in [vocabulary, *files]:
            read_bound(record)
        return {"schema": "cigar.retrieval-token-response.v1", "tokens": len(tokens), "tokenizer": TARGET}
    finally:
        sys.path.remove(str(root))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--implementation", type=Path, required=True)
    args = parser.parse_args()
    try:
        request = sys.stdin.buffer.read(MAX_REQUEST + 1)
        # Manifest is a command-bound control file, never an input-selected executable.
        manifest = read_manifest(args.implementation)
        response = count(request, manifest)
        sys.stdout.buffer.write((json.dumps(response, separators=(",", ":")) + "\n").encode())
    except Exception as error:
        sys.stderr.write(json.dumps({"schema": "cigar.retrieval-token-error.v1",
                                     "error_class": type(error).__name__}) + "\n")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
