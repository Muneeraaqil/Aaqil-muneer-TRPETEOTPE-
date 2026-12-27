from __future__ import annotations

import json
from pathlib import Path

from sandboxkit.cli import main


def test_cli_offline_quickstart(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    workspace = tmp_path / "workspace"
    audit = tmp_path / "audit.jsonl"
    code = main(
        [
            "run",
            "--backend",
            "local",
            "--agent",
            "scripted",
            "--script",
            str(repo / "examples" / "scripted-hello.yaml"),
            "--policy",
            str(repo / "examples" / "policy.strict.yaml"),
            "--workspace",
            str(workspace),
            "--audit",
            str(audit),
            "--json",
        ]
    )
    assert code == 0
    assert (workspace / "hello.txt").read_text(encoding="utf-8").startswith("hello from sandboxkit")
    lines = audit.read_text(encoding="utf-8").strip().splitlines()
    assert lines
    assert json.loads(lines[0])["event"] == "run_start"


def test_cli_policy_validate() -> None:
    repo = Path(__file__).resolve().parents[1]
    assert main(["policy", "validate", str(repo / "examples" / "policy.strict.yaml")]) == 0


def test_cli_backends(capsys) -> None:
    assert main(["backends"]) == 0
    captured = capsys.readouterr()
    assert "local:" in captured.out


def test_cli_openai_requires_task() -> None:
    assert main(["run", "--agent", "openai", "--backend", "local"]) == 1
