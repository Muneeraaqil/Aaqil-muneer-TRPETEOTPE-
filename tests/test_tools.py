from __future__ import annotations

from pathlib import Path

from sandboxkit.sandbox import LocalSandbox
from sandboxkit.tools import ToolContext, execute_tool


def _ctx(policy, workspace: Path) -> ToolContext:
    return ToolContext(policy=policy, workspace=workspace.resolve(), sandbox=LocalSandbox())


def test_write_read_and_list(policy, workspace: Path) -> None:
    ctx = _ctx(policy, workspace)
    written = execute_tool(ctx, "write_file", {"path": "hello.txt", "content": "hi"})
    assert written.ok
    listed = execute_tool(ctx, "list_dir", {"path": "."})
    assert listed.ok
    assert "hello.txt" in listed.output
    read = execute_tool(ctx, "read_file", {"path": "hello.txt"})
    assert read.ok
    assert read.output == "hi"


def test_shell_allow_and_deny(policy, workspace: Path) -> None:
    ctx = _ctx(policy, workspace)
    ok = execute_tool(ctx, "shell", {"argv": ["echo", "hello"]})
    assert ok.ok
    assert "hello" in ok.output
    denied = execute_tool(ctx, "shell", {"argv": ["rm", "-rf", "."]})
    assert denied.denied
    assert not denied.ok


def test_shell_timeout(policy, workspace: Path) -> None:
    ctx = _ctx(policy, workspace)
    result = execute_tool(ctx, "shell", {"argv": ["sleep", "5"]})
    assert not result.ok
    assert result.details is not None
    assert result.details["timed_out"] is True


def test_path_escape_denied(policy, workspace: Path) -> None:
    ctx = _ctx(policy, workspace)
    result = execute_tool(ctx, "read_file", {"path": "../outside.txt"})
    assert result.denied


def test_denied_secret_path(policy, workspace: Path) -> None:
    secret_dir = workspace / ".ssh"
    secret_dir.mkdir()
    (secret_dir / "id_rsa").write_text("nope", encoding="utf-8")
    ctx = _ctx(policy, workspace)
    result = execute_tool(ctx, "read_file", {"path": ".ssh/id_rsa"})
    assert result.denied


def test_http_disabled(policy, workspace: Path) -> None:
    ctx = _ctx(policy, workspace)
    result = execute_tool(ctx, "http_get", {"url": "https://example.com"})
    assert result.denied
    assert "network is disabled" in result.output


def test_write_disabled(policy, workspace: Path) -> None:
    locked = policy.__class__(
        name=policy.name,
        timeout_seconds=policy.timeout_seconds,
        max_output_bytes=policy.max_output_bytes,
        max_steps=policy.max_steps,
        network=policy.network,
        filesystem=policy.filesystem.__class__(allow_write=False, denied_globs=()),
        commands=policy.commands,
        resources=policy.resources,
    )
    ctx = _ctx(locked, workspace)
    result = execute_tool(ctx, "write_file", {"path": "x.txt", "content": "no"})
    assert result.denied
    assert not (workspace / "x.txt").exists()
