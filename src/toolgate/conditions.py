"""Conditions that a rule can place on a tool's input.

Every condition returns True, False, or raises :class:`Unclear` when the value has the wrong
shape to judge. The policy treats ``Unclear`` as "not satisfied" for an allow rule and as
"satisfied" for an ask or deny rule, so a surprising input never widens what is permitted.
"""

from __future__ import annotations

import math
import re
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Any


class Unclear(Exception):
    pass


Condition = Callable[[Any, Any, str], bool]


def _number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise Unclear(f"{value!r} is not a number")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise Unclear(f"{value!r} is not text")
    return value


def equals(value: Any, wanted: Any, action: str) -> bool:
    return type(value) is type(wanted) and value == wanted


def one_of(value: Any, wanted: list[Any], action: str) -> bool:
    return any(equals(value, w, action) for w in wanted)


def at_most(value: Any, limit: float, action: str) -> bool:
    return _number(value) <= limit


def above(value: Any, limit: float, action: str) -> bool:
    return _number(value) > limit


def matches(value: Any, pattern: str, action: str) -> bool:
    """Whole-string match. A partial match would let ``safe; anything`` through."""
    return re.fullmatch(pattern, _text(value), re.DOTALL) is not None


def contains(value: Any, needle: str, action: str) -> bool:
    return needle.casefold() in _text(value).casefold()


def email_domain(value: Any, domains: list[str], action: str) -> bool:
    """Every recipient must be at one of the domains (or, for ask and deny, any recipient)."""
    items = value if isinstance(value, list) else [value]
    if not items:
        raise Unclear("no recipients")
    results = []
    for item in items:
        address = re.fullmatch(r"[^@\s,;<>]+@([A-Za-z0-9.-]+)", _text(item).strip())
        if not address:
            raise Unclear(f"{item!r} is not a single address")
        results.append(address.group(1).lower() in {d.lower() for d in domains})
    return all(results) if action == "allow" else any(results)


def under(value: Any, roots: list[str] | str, action: str) -> bool:
    """The path, once ``..`` and symlinks are resolved, is inside one of the folders."""
    path = Path(_text(value)).expanduser().resolve()
    roots = [roots] if isinstance(roots, str) else roots
    return any(path.is_relative_to(Path(r).expanduser().resolve()) for r in roots)


_SHELL_SYNTAX = re.compile(r"[;&|<>$`(){}\n\r\\*?\[\]~#!]")


def command(value: Any, prefixes: list[str], action: str) -> bool:
    """Match a shell command by its leading words.

    For allow rules the command must be one plain command: pipes, substitutions, redirects and
    the like never match, because what follows them would run unchecked. For ask and deny rules
    the words are searched for anywhere in the line.
    """
    text = _text(value)
    wanted = [p.split() for p in prefixes]
    if action == "allow":
        if _SHELL_SYNTAX.search(text):
            return False
        try:
            words = shlex.split(text)
        except ValueError:
            return False
        return any(words[: len(w)] == w for w in wanted)
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
        lexer.whitespace_split = False
        lexer.commenters = ""
        words = [re.split(r"[\\/]", w)[-1] or w for w in lexer]
    except ValueError as exc:
        raise Unclear(str(exc)) from exc
    return any(words[i : i + len(w)] == w for w in wanted for i in range(len(words)))


CONDITIONS: dict[str, Condition] = {
    "equals": equals,
    "one_of": one_of,
    "at_most": at_most,
    "above": above,
    "matches": matches,
    "contains": contains,
    "email_domain": email_domain,
    "under": under,
    "command": command,
}
