"""A small JSON reader that remembers line numbers.

The standard library parser does not report where an object started, and policy
validation is much more useful when it can say "statement 2, line 14". This reader
accepts the same grammar as ``json.loads`` (it delegates string and number decoding
to it) and returns ``LocDict`` / ``LocList`` values that carry a ``line`` attribute.
"""

from __future__ import annotations

import json
import re

__all__ = ["JsonLocError", "LocDict", "LocList", "loads"]


class JsonLocError(ValueError):
    def __init__(self, message: str, line: int, col: int):
        super().__init__(f"{message} (line {line}, column {col})")
        self.msg = message
        self.line = line
        self.col = col


class LocDict(dict):
    """dict with the line where it opened and the line of each key."""

    line: int | None = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.key_lines: dict[str, int] = {}
        self.duplicate_keys: list[tuple[str, int]] = []


class LocList(list):
    line: int | None = None


_WS = re.compile(r"[ \t\r\n]*")
_NUMBER = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?")
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"')


class _Reader:
    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self._line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def where(self, pos: int | None = None) -> tuple[int, int]:
        pos = self.pos if pos is None else pos
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, pos - self._line_starts[lo] + 1

    def fail(self, message: str, pos: int | None = None):
        line, col = self.where(pos)
        raise JsonLocError(message, line, col)

    def skip(self):
        self.pos = _WS.match(self.text, self.pos).end()

    def value(self):
        self.skip()
        if self.pos >= len(self.text):
            self.fail("unexpected end of input")
        ch = self.text[self.pos]
        if ch == "{":
            return self.obj()
        if ch == "[":
            return self.arr()
        if ch == '"':
            return self.string()
        for word, val in (("true", True), ("false", False), ("null", None)):
            if self.text.startswith(word, self.pos):
                self.pos += len(word)
                return val
        m = _NUMBER.match(self.text, self.pos)
        if m and m.end() > self.pos:
            self.pos = m.end()
            return json.loads(m.group(0))
        self.fail(f"unexpected character {ch!r}")

    def string(self) -> str:
        m = _STRING.match(self.text, self.pos)
        if not m:
            self.fail("invalid string literal")
        self.pos = m.end()
        return json.loads(m.group(0))

    def obj(self) -> LocDict:
        out = LocDict()
        out.line = self.where()[0]
        self.pos += 1
        self.skip()
        if self.text.startswith("}", self.pos):
            self.pos += 1
            return out
        while True:
            self.skip()
            if not self.text.startswith('"', self.pos):
                self.fail("expected a quoted key")
            key_line = self.where()[0]
            key = self.string()
            self.skip()
            if not self.text.startswith(":", self.pos):
                self.fail("expected ':' after key")
            self.pos += 1
            val = self.value()
            if key in out:
                out.duplicate_keys.append((key, key_line))
            out[key] = val
            out.key_lines[key] = key_line
            self.skip()
            if self.text.startswith(",", self.pos):
                self.pos += 1
                continue
            if self.text.startswith("}", self.pos):
                self.pos += 1
                return out
            self.fail("expected ',' or '}'")

    def arr(self) -> LocList:
        out = LocList()
        out.line = self.where()[0]
        self.pos += 1
        self.skip()
        if self.text.startswith("]", self.pos):
            self.pos += 1
            return out
        while True:
            out.append(self.value())
            self.skip()
            if self.text.startswith(",", self.pos):
                self.pos += 1
                continue
            if self.text.startswith("]", self.pos):
                self.pos += 1
                return out
            self.fail("expected ',' or ']'")


def loads(text: str):
    """Parse JSON text into LocDict/LocList values. Raises JsonLocError with a line hint."""
    if text.startswith("﻿"):
        text = text[1:]
    reader = _Reader(text)
    val = reader.value()
    reader.skip()
    if reader.pos != len(text):
        reader.fail("extra data after the JSON value")
    return val
