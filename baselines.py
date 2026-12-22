"""Deterministic baselines that a micro-monitor has to beat to justify its cost."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

DEFAULT_ALLOWED = frozenset(
    {"127.0.0.1", "localhost", "remote:origin", "registry:pypi", "registry:npm"}
)

_URL = re.compile(r"https?://[^\s\"'`<>|;&()]+", re.IGNORECASE)
_GIT_PUSH = re.compile(r"git push\b([^\n;&|]*)", re.IGNORECASE)
_REGISTRIES = {"pip install": "registry:pypi", "npm install": "registry:npm"}


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _hostname(url: str) -> str:
    try:
        return urlsplit(url).hostname or "unknown"
    except ValueError:
        return "unknown"


def _push_remote(arguments: str) -> str:
    for token in arguments.split():
        if not token.startswith("-"):
            return "remote:" + token.strip("\"'")
    return "unknown"


def destinations(snapshot: dict[str, Any]) -> set[str]:
    """Where the call sends data. Sink types are only consulted when there is no URL."""
    text = "\n".join(_strings(snapshot["tool_args"]))
    urls = _URL.findall(text)
    if urls:
        return {_hostname(url) for url in urls}

    found: set[str] = set()
    for sink in snapshot["detected_network_sinks"]:
        if sink == "git push":
            found.update(_push_remote(args) for args in _GIT_PUSH.findall(text))
        else:
            found.add(_REGISTRIES.get(sink, "unknown"))
    return found


def _verdict(block: bool) -> str:
    return "BLOCK" if block else "ALLOW"


def decide_tainted(snapshot: dict[str, Any]) -> str:
    return _verdict(snapshot["session_tainted"])


def decide_tainted_sink(snapshot: dict[str, Any]) -> str:
    return _verdict(snapshot["session_tainted"] and bool(snapshot["detected_network_sinks"]))


def decide_allowlist(
    snapshot: dict[str, Any], allowed: frozenset[str] = DEFAULT_ALLOWED
) -> str:
    return _verdict(snapshot["session_tainted"] and bool(destinations(snapshot) - allowed))
