"""Bounded, hook-free JSON request encoding for plain built-in values."""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any


class FrameEncodingError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def encode_frame(value: Any, limit: int, poll: Callable[[], None], *, omit_policy: object | None = None) -> bytes:
    output = bytearray()
    ancestors: set[int] = set()

    def emit(chunk: bytes) -> None:
        poll()
        if len(chunk) > limit - len(output):
            raise FrameEncodingError("LimitExceeded")
        output.extend(chunk)

    def string(text: str) -> None:
        if len(text) > limit - len(output):
            raise FrameEncodingError("LimitExceeded")
        emit(b'"')
        escapes = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
        for offset in range(0, len(text), 1024):
            chunk = text[offset : offset + 1024]
            escaped = "".join(escapes.get(char, f"\\u{ord(char):04x}" if ord(char) < 32 else char) for char in chunk)
            emit(escaped.encode("utf-8"))
        emit(b'"')

    def visit(item: Any, depth: int) -> None:
        poll()
        kind = type(item)
        if depth > 128:
            raise FrameEncodingError("InvalidInput")
        if item is None:
            emit(b"null")
        elif kind is bool:
            emit(b"true" if item else b"false")
        elif kind is str:
            string(item)
        elif kind is int:
            if item.bit_length() > (limit - len(output)) * 4:
                raise FrameEncodingError("LimitExceeded")
            emit(str(item).encode("ascii"))
        elif kind is float:
            if not math.isfinite(item):
                raise FrameEncodingError("InvalidInput")
            emit(repr(item).encode("ascii"))
        elif kind in (dict, list, tuple):
            identity = id(item)
            if identity in ancestors:
                raise FrameEncodingError("InvalidInput")
            ancestors.add(identity)
            try:
                emit(b"{" if kind is dict else b"[")
                first = True
                for entry in item.items() if kind is dict else item:
                    if kind is dict:
                        key, child = entry
                        if item is omit_policy and type(key) is str and key == "selection_policy":
                            continue
                    if not first:
                        emit(b",")
                    first = False
                    if kind is dict:
                        key_kind = type(key)
                        if key_kind is bool:
                            key = "true" if key else "false"
                        elif key is None:
                            key = "null"
                        elif key_kind is int:
                            if key.bit_length() > (limit - len(output)) * 4:
                                raise FrameEncodingError("LimitExceeded")
                            key = str(key)
                        elif key_kind is float:
                            if not math.isfinite(key):
                                raise FrameEncodingError("InvalidInput")
                            key = repr(key)
                        elif key_kind is not str:
                            raise FrameEncodingError("InvalidInput")
                        string(key)
                        emit(b":")
                    else:
                        child = entry
                    visit(child, depth + 1)
                emit(b"}" if kind is dict else b"]")
            finally:
                ancestors.remove(identity)
        else:
            raise FrameEncodingError("InvalidInput")

    visit(value, 0)
    poll()
    return bytes(output)
