"""Action, ARN and string matching with IAM wildcards and policy variables.

Rules implemented (from the IAM User Guide pages listed in README "Sources"):

* Action prefix and name are case insensitive; ``*`` and ``?`` are wildcards.
* Resource ARNs are case sensitive. ``*`` and ``?`` work inside each colon separated
  segment; a ``*`` that ends a segment may expand past the colon.
* Policy variables ``${key}`` and ``${key, 'default'}`` are replaced from the request
  context (key names are case insensitive). ``${*}``, ``${?}`` and ``${$}`` are literal
  characters. Variables only work when the policy Version is 2012-10-17; otherwise the
  text is literal. A variable with no value makes that pattern match nothing.
"""

from __future__ import annotations

import re
from functools import lru_cache

# A token is ("lit", text) or ("star", "") or ("q", "")
Token = tuple[str, str]

_VAR = re.compile(r"\$\{([^}]*)\}")
_DEFAULT = re.compile(r"^\s*([^,]+?)\s*,\s*'([^']*)'\s*$")
_SPECIAL = {"*": "*", "?": "?", "$": "$"}


class Missing:
    """Marker for a context key that has no value."""


def ctx_get(ctx: dict, key: str):
    """Case-insensitive context lookup. Context dicts are stored with lowercase keys."""
    return ctx.get(key.lower())


def _wild_tokens(text: str) -> list[Token]:
    out: list[Token] = []
    buf = []
    for ch in text:
        if ch in "*?":
            if buf:
                out.append(("lit", "".join(buf)))
                buf = []
            out.append(("star", "") if ch == "*" else ("q", ""))
        else:
            buf.append(ch)
    if buf:
        out.append(("lit", "".join(buf)))
    return out


def tokenize(pattern: str, ctx: dict | None, variables: bool) -> list[Token] | None:
    """Split a pattern into literal and wildcard tokens, resolving policy variables.

    Returns None when a variable has no value (the pattern then matches nothing).
    """
    if not variables or "${" not in pattern:
        return _wild_tokens(pattern)
    out: list[Token] = []
    pos = 0
    for m in _VAR.finditer(pattern):
        out.extend(_wild_tokens(pattern[pos : m.start()]))
        inner = m.group(1)
        if inner in _SPECIAL:
            out.append(("lit", _SPECIAL[inner]))
        else:
            dm = _DEFAULT.match(inner)
            key, default = (dm.group(1), dm.group(2)) if dm else (inner.strip(), None)
            val = ctx_get(ctx or {}, key)
            if isinstance(val, list | tuple):
                val = None  # multivalued keys cannot be variables
            if val is None or val is Missing:
                if default is None:
                    return None
                val = default
            out.append(("lit", str(val)))
        pos = m.end()
    out.extend(_wild_tokens(pattern[pos:]))
    return out


def tokens_to_literal(tokens: list[Token]) -> str:
    """Join tokens back to text with wildcards as literal characters (for *Equals ops)."""
    return "".join(t[1] if t[0] == "lit" else ("*" if t[0] == "star" else "?") for t in tokens)


def _regex_plain(tokens: tuple[Token, ...], ignore_case: bool) -> re.Pattern:
    parts = []
    for kind, text in tokens:
        if kind == "lit":
            parts.append(re.escape(text))
        elif kind == "star":
            parts.append(".*")
        else:
            parts.append(".")
    return re.compile("^" + "".join(parts) + "$", re.DOTALL | (re.IGNORECASE if ignore_case else 0))


_plain_cache = lru_cache(maxsize=4096)(_regex_plain)


def like(tokens: list[Token], value: str, ignore_case: bool = False) -> bool:
    return bool(_plain_cache(tuple(tokens), ignore_case).match(value))


@lru_cache(maxsize=4096)
def _arn_regex(tokens: tuple[Token, ...]) -> re.Pattern:
    """Segment-aware ARN regex. The first five colons separate segments."""
    flat: list[tuple[str, str]] = []  # (kind, char)
    for kind, text in tokens:
        if kind == "lit":
            flat.extend(("lit", c) for c in text)
        else:
            flat.append((kind, ""))
    parts = []
    seg = 0
    for i, (kind, ch) in enumerate(flat):
        if kind == "lit":
            parts.append(re.escape(ch))
            if ch == ":" and seg < 5:
                seg += 1
            continue
        in_resource = seg >= 5
        nxt = flat[i + 1] if i + 1 < len(flat) else None
        ends_segment = nxt is None or (nxt == ("lit", ":") and seg < 5)
        if kind == "star":
            parts.append(".*" if in_resource or ends_segment else "[^:]*")
        else:
            parts.append("." if in_resource else "[^:]")
    return re.compile("^" + "".join(parts) + "$", re.DOTALL)


def action_matches(pattern: str, action: str) -> bool:
    if pattern == "*":
        return True
    if ":" not in pattern or ":" not in action:
        return False
    return like(_wild_tokens(pattern), action, ignore_case=True)


def resource_matches(pattern: str, resource: str, ctx: dict | None = None, variables: bool = True) -> bool:
    if pattern == "*":
        return True
    if resource == "*":
        return False
    tokens = tokenize(pattern, ctx, variables)
    if tokens is None:
        return False
    return bool(_arn_regex(tuple(tokens)).match(resource))


def arn_condition_matches(pattern_tokens: list[Token], value: str) -> bool:
    """ArnLike/ArnEquals: each of the six colon separated components is checked separately."""
    pattern = tokens_to_literal(pattern_tokens)
    if pattern == "*":
        return True
    p_parts = _split_tokens_on_colon(pattern_tokens, 5)
    v_parts = value.split(":", 5)
    if len(p_parts) != len(v_parts):
        return False
    return all(like(p, v) for p, v in zip(p_parts, v_parts, strict=True))


def _split_tokens_on_colon(tokens: list[Token], maxsplit: int) -> list[list[Token]]:
    parts: list[list[Token]] = [[]]
    for kind, text in tokens:
        if kind != "lit":
            parts[-1].append((kind, text))
            continue
        buf = []
        for ch in text:
            if ch == ":" and len(parts) <= maxsplit:
                if buf:
                    parts[-1].append(("lit", "".join(buf)))
                    buf = []
                parts.append([])
            else:
                buf.append(ch)
        if buf:
            parts[-1].append(("lit", "".join(buf)))
    return parts


def has_wildcard(text: str) -> bool:
    return "*" in text or "?" in text


def example_for_pattern(pattern: str, filler: str = "example") -> str:
    """A concrete value that a wildcard pattern matches (used for diff examples)."""
    if pattern == "*":
        return "*"
    return pattern.replace("*", filler).replace("?", "x")
