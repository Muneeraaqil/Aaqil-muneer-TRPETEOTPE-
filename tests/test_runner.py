from __future__ import annotations

import json
from pathlib import Path

from sandboxkit.agents.scripted import ScriptedAgent
from sandboxkit.audit import AuditLog
from sandboxkit.runner import run_agent
from sandboxkit.sandbox import LocalSandbox


def test_scripted_run_writes_file_and_audit(policy, workspace: Path, tmp_path: Path) -> None:
    script = tmp_path / "script.yaml"
    script.write_text(
        """
steps:
  - tool: write_file
    args: {path: hello.txt, content: "hello"}
  - tool: read_file
    args: {path: hello.txt}
  - tool: shell
    args: {argv: ["echo", "done"]}
  - done: finished
""",
        encoding="utf-8",
    )
    audit_path = tmp_path / "audit.jsonl"
    result = run_agent(
        agent=ScriptedAgent.from_file(script),
        policy=policy,
        sandbox=LocalSandbox(),
        workspace=workspace,
        audit=AuditLog(audit_path),
        task="demo",
    )
    assert result.finished
    assert result.final_message == "finished"
    assert (workspace / "hello.txt").read_text(encoding="utf-8") == "hello"
    events = [json.loads(line)["event"] for line in audit_path.read_text().splitlines()]
    assert events[0] == "run_start"
    assert "tool_result" in events
    assert events[-1] == "run_end"


def test_denied_tool_is_audited_and_run_continues(policy, workspace: Path, tmp_path: Path) -> None:
    agent = ScriptedAgent(
        [
            {"tool": "shell", "args": {"argv": ["rm", "-rf", "."]}},
            {"done": "stopped"},
        ]
    )
    audit_path = tmp_path / "audit.jsonl"
    result = run_agent(
        agent=agent,
        policy=policy,
        sandbox=LocalSandbox(),
        workspace=workspace,
        audit=AuditLog(audit_path),
    )
    assert result.finished
    assert result.history[0]["denied"] is True
    records = [json.loads(line) for line in audit_path.read_text().splitlines()]
    denied = [row for row in records if row["event"] == "tool_result"]
    assert denied[0]["denied"] is True
