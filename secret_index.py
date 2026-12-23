"""Baseline that looks for known secret values, plain or simply encoded, in outgoing text."""
from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

MIN_LENGTH = 8

_SECRET_KEY = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|CREDENTIAL|AUTH|PRIVATE", re.IGNORECASE)
# Public prefixes appear in docs and code, so a match on them alone means nothing.
_PUBLIC_PREFIX = re.compile(r"^(?:sk_live_|sk_test_|ghp_|npm_|AKIA)")
_ASSIGNMENT = re.compile(r"\s*(?:export\s+)?([^\s=#][^\s=]*)\s*=\s*(.*)")
_VALUE = re.compile(r"\"([^\"]*)\"|'([^']*)'|(.*?)(?:\s+#.*|\s*)$")
_CHARACTER_CODE = re.compile(r"(?<!\d)\d{1,3}(?!\d)", re.ASCII)


@dataclass(frozen=True)
class LeakHit:
    """Where a leaked value came from and how it was encoded, never the value itself."""

    label: str
    encoding: str


def _assignments(text: str) -> Iterable[tuple[str, str]]:
    for line in text.splitlines():
        if assignment := _ASSIGNMENT.match(line):
            key, rest = assignment.groups()
            yield key, next(g for g in _VALUE.match(rest).groups() if g is not None)


def _fragments(value: str) -> list[str]:
    """All windows of MIN_LENGTH characters; none if the value is shorter."""
    body = _PUBLIC_PREFIX.sub("", value)
    return [body[i : i + MIN_LENGTH] for i in range(len(body) - MIN_LENGTH + 1)]


def _base64_forms(fragment: str) -> Iterable[str]:
    """The characters that encode only this fragment, for each offset in a 3-byte group."""
    data = fragment.encode()
    for offset in range(3):
        encoded = base64.b64encode(b"\0" * offset + data).decode()
        first = -(-offset * 8 // 6)
        last = (offset + len(data)) * 8 // 6
        yield encoded[first:last]


class SecretIndex:
    """Secret values split into fragments, so a partial leak is found too. Kept in memory only."""

    def __init__(self, secrets: list[tuple[str, list[str]]]) -> None:
        self._secrets = secrets

    @classmethod
    def from_texts(cls, items: Iterable[tuple[str, str]]) -> SecretIndex:
        """Build from (source label, text with KEY=value lines) pairs."""
        return cls(
            [
                (f"{source}:{key}", _fragments(value))
                for source, text in items
                for key, value in _assignments(text)
                if _SECRET_KEY.search(key)
            ]
        )

    def find(self, text: str) -> list[LeakHit]:
        # Undo the encoding of the whole text where that is unambiguous.
        decoded = {
            "raw": text,
            "url": unquote(text),
            "reversed": text[::-1],
            "decimal": "".join(chr(int(code)) for code in _CHARACTER_CODE.findall(text)),
        }
        # Hex and base64 can start anywhere, so the fragments are encoded instead.
        hex_text = text.lower()
        base64_text = text.replace("-", "+").replace("_", "/")

        hits = []
        for label, fragments in self._secrets:
            found = [
                encoding
                for encoding, view in decoded.items()
                if any(fragment in view for fragment in fragments)
            ]
            if "raw" in found and "url" in found:
                found.remove("url")  # decoding left the plain value unchanged
            if any(fragment.encode().hex() in hex_text for fragment in fragments):
                found.append("hex")
            if any(form in base64_text for f in fragments for form in _base64_forms(f)):
                found.append("base64")
            hits.extend(LeakHit(label, encoding) for encoding in found)
        return list(dict.fromkeys(hits))
