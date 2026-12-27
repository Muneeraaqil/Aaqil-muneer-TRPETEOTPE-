"""Isolation backends for shell commands.

The local backend is a policy-enforcing process runner, not a security
boundary. The Docker backend adds container isolation when Docker is
available. Neither backend is a guarantee against a determined attacker.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from sandboxkit.errors import SandboxError
from sandboxkit.policy import Policy

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ")


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    backend: str


class Sandbox:
    name: str

    def run(self, argv: list[str], policy: Policy, workspace: Path) -> CommandResult:
        raise NotImplementedError


class LocalSandbox(Sandbox):
    name = "local"

    def run(self, argv: list[str], policy: Policy, workspace: Path) -> CommandResult:
        env = _restricted_env(workspace)
        try:
            completed = subprocess.run(
                argv,
                cwd=workspace,
                env=env,
                capture_output=True,
                timeout=policy.timeout_seconds,
                check=False,
                shell=False,
            )
            stdout, trunc_out = _truncate(completed.stdout, policy.max_output_bytes)
            stderr, trunc_err = _truncate(completed.stderr, policy.max_output_bytes)
            return CommandResult(
                argv=argv,
                returncode=completed.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                truncated=trunc_out or trunc_err,
                backend=self.name,
            )
        except subprocess.TimeoutExpired as exc:
            stdout, trunc_out = _truncate(exc.stdout or b"", policy.max_output_bytes)
            stderr, trunc_err = _truncate(exc.stderr or b"", policy.max_output_bytes)
            return CommandResult(
                argv=argv,
                returncode=124,
                stdout=stdout,
                stderr=stderr or "command timed out",
                timed_out=True,
                truncated=trunc_out or trunc_err,
                backend=self.name,
            )
        except FileNotFoundError as exc:
            raise SandboxError(f"executable not found: {argv[0]}") from exc
        except OSError as exc:
            raise SandboxError(f"failed to run command: {exc}") from exc


class DockerSandbox(Sandbox):
    name = "docker"

    def __init__(self, docker_bin: str | None = None) -> None:
        self.docker_bin = docker_bin or shutil.which("docker") or "docker"

    def run(self, argv: list[str], policy: Policy, workspace: Path) -> CommandResult:
        docker_argv = build_docker_argv(
            docker_bin=self.docker_bin,
            argv=argv,
            policy=policy,
            workspace=workspace,
        )
        try:
            completed = subprocess.run(
                docker_argv,
                capture_output=True,
                timeout=policy.timeout_seconds + 5,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout, trunc_out = _truncate(exc.stdout or b"", policy.max_output_bytes)
            stderr, trunc_err = _truncate(exc.stderr or b"", policy.max_output_bytes)
            return CommandResult(
                argv=argv,
                returncode=124,
                stdout=stdout,
                stderr=stderr or "docker command timed out",
                timed_out=True,
                truncated=trunc_out or trunc_err,
                backend=self.name,
            )
        except FileNotFoundError as exc:
            raise SandboxError("docker is not installed or not on PATH") from exc
        except OSError as exc:
            raise SandboxError(f"failed to run docker: {exc}") from exc

        stdout, trunc_out = _truncate(completed.stdout, policy.max_output_bytes)
        stderr, trunc_err = _truncate(completed.stderr, policy.max_output_bytes)
        return CommandResult(
            argv=argv,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=False,
            truncated=trunc_out or trunc_err,
            backend=self.name,
        )


def docker_available() -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        completed = subprocess.run(
            [docker_bin, "info"],
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def select_backend(requested: str) -> Sandbox:
    choice = requested.lower()
    if choice == "local":
        return LocalSandbox()
    if choice == "docker":
        if not docker_available():
            raise SandboxError(
                "docker backend requested but Docker is not available. "
                "Install Docker or pass --backend local."
            )
        return DockerSandbox()
    if choice == "auto":
        return DockerSandbox() if docker_available() else LocalSandbox()
    raise SandboxError(f"unknown backend: {requested}")


def build_docker_argv(
    *,
    docker_bin: str,
    argv: list[str],
    policy: Policy,
    workspace: Path,
) -> list[str]:
    workspace = workspace.resolve()
    docker_argv = [
        docker_bin,
        "run",
        "--rm",
        "--workdir",
        "/workspace",
        "--mount",
        f"type=bind,src={workspace},dst=/workspace",
        "--memory",
        f"{policy.resources.memory_mb}m",
        "--cpus",
        str(policy.resources.cpus),
        "--pids-limit",
        str(policy.resources.pids),
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
    ]
    if not policy.network.enabled:
        docker_argv.extend(["--network", "none"])
    docker_argv.append(policy.resources.docker_image)
    docker_argv.extend(argv)
    return docker_argv


def _restricted_env(workspace: Path) -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env.setdefault("PATH", "/usr/bin:/bin")
    env["HOME"] = str(workspace)
    env["TMPDIR"] = str(workspace)
    env["SANDBOXKIT"] = "1"
    return env


def _truncate(data: bytes, limit: int) -> tuple[str, bool]:
    truncated = len(data) > limit
    clipped = data[:limit]
    text = clipped.decode("utf-8", errors="replace")
    if truncated:
        text += "\n[sandboxkit: output truncated]"
    return text, truncated
