from __future__ import annotations

import json
from pathlib import Path

from sandboxkit.audit import AuditLog


def test_audit_log_writes_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, run_id="abc")
    log.emit("run_start", backend="local")
    log.emit("tool_result", tool="shell", ok=True)
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    second = json.loads(lines[1])
    assert first["run_id"] == "abc"
    assert first["seq"] == 1
    assert first["event"] == "run_start"
    assert second["seq"] == 2
    assert second["tool"] == "shell"
