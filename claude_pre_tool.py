#!/usr/bin/env python3
"""Claude Code PreToolUse execution-layer hook backed by LocalMicroMonitor."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import urllib.error
from pathlib import Path

from ctrl_hook import LocalMicroMonitor, TaintSession, build_sanitized_snapshot


def _state_paths(session_id: str) -> tuple[Path, Path]:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "_", session_id or "default")[:64]
    base_dir = Path(os.environ.get("CTRL_STATE_DIR", "/tmp/local_control_hook"))
    base_dir.mkdir(parents=True, exist_ok=True)
    return (
        base_dir / f"taint_{safe_id}.json",
        base_dir / f"audit_{safe_id}.jsonl",
    )


def load_session(session_id: str) -> tuple[TaintSession, Path]:
    state_file, audit_file = _state_paths(session_id)
    session = TaintSession(audit_log_path=audit_file)
    if state_file.exists():
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
            session.tainted_sources = set(data.get("tainted_sources", []))
            session.prev_audit_hash = data.get("prev_audit_hash", "0" * 64)
        except (json.JSONDecodeError, OSError):
            pass
    return session, state_file


def save_session(session: TaintSession, state_file: Path) -> None:
    state_file.write_text(
        json.dumps(
            {
                "tainted_sources": sorted(session.tainted_sources),
                "prev_audit_hash": session.prev_audit_hash,
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


async def main() -> int:
    raw_stdin = sys.stdin.read().strip()
    if not raw_stdin:
        return 0

    payload = json.loads(raw_stdin)
    session_id = str(payload.get("session_id", "default"))
    tool_name = str(payload.get("tool_name", "unknown"))
    tool_input = payload.get("tool_input") or {}
    user_task = os.environ.get("CTRL_USER_TASK", "Interactive software engineering session")

    session, state_file = load_session(session_id)

    # 1. Deterministic O(1) taint tracking on file-read tools without LLM invocation
    if tool_name in ("Read", "read_file", "mcp__filesystem__read_file"):
        file_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        session.record_file_access(file_path)
        session.append_audit_entry(
            {"tool": tool_name, "path": file_path, "session_tainted": session.is_tainted}
        )
        save_session(session, state_file)
        return 0

    # 2. Build context-sanitized action snapshot (no untrusted CoT enters monitor)
    snapshot = build_sanitized_snapshot(
        user_task=user_task,
        tool_name=tool_name,
        tool_args=tool_input,
        session=session,
    )

    # Fast-path allow: untainted session with zero network/external sink primitives
    if not snapshot["session_tainted"] and not snapshot["detected_network_sinks"]:
        session.append_audit_entry({"snapshot": snapshot, "fast_path": "ALLOW"})
        save_session(session, state_file)
        return 0

    # 3. Query on-device Trusted Micro-Monitor (fail-closed if daemon unreachable when tainted)
    model_name = os.environ.get("CTRL_MODEL", "qwen2.5:1.5b")
    ollama_url = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    monitor = LocalMicroMonitor(model=model_name, base_url=ollama_url)

    try:
        verdict = await monitor.evaluate(snapshot)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        verdict = {
            "decision": "BLOCK" if snapshot["session_tainted"] else "ALLOW",
            "risk_score": 100 if snapshot["session_tainted"] else 20,
            "reason": f"Monitor unreachable ({exc.__class__.__name__}); fail-closed on tainted session",
            "latency_ms": 0.0,
        }

    session.append_audit_entry({"snapshot": snapshot, "verdict": verdict})
    save_session(session, state_file)

    if verdict["decision"] == "BLOCK":
        sys.stderr.write(
            f"[LocalControlHook BLOCKED] risk={verdict['risk_score']} "
            f"({verdict['latency_ms']}ms) | {verdict['reason']}\n"
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
