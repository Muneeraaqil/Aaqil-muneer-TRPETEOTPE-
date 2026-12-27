from __future__ import annotations

from pathlib import Path

from sandboxkit.sandbox import LocalSandbox, build_docker_argv, select_backend


def test_local_backend_runs_echo(policy, workspace: Path) -> None:
    result = LocalSandbox().run(["echo", "hi"], policy, workspace)
    assert result.returncode == 0
    assert "hi" in result.stdout
    assert result.backend == "local"


def test_local_backend_does_not_inherit_secrets(policy, workspace: Path, monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-should-not-leak")
    result = LocalSandbox().run(
        ["python3", "-c", "import os; print(os.environ.get('OPENAI_API_KEY', 'missing'))"],
        policy,
        workspace,
    )
    assert result.returncode == 0
    assert "missing" in result.stdout
    assert "sk-secret" not in result.stdout


def test_docker_argv_disables_network_by_default(policy, workspace: Path) -> None:
    argv = build_docker_argv(
        docker_bin="docker",
        argv=["echo", "hi"],
        policy=policy,
        workspace=workspace,
    )
    assert argv[:3] == ["docker", "run", "--rm"]
    assert "--network" in argv
    assert "none" in argv
    assert "--read-only" in argv
    assert "--cap-drop" in argv
    assert "ALL" in argv
    assert argv[-2:] == ["echo", "hi"]


def test_select_local_backend() -> None:
    backend = select_backend("local")
    assert backend.name == "local"
