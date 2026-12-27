"""Load and evaluate allow/deny policy for agent tool calls."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from sandboxkit.errors import PolicyDenied, PolicyError

DEFAULT_POLICY_RESOURCE = Path(__file__).resolve().parent / "data" / "default-policy.yaml"


@dataclass(frozen=True)
class NetworkPolicy:
    enabled: bool = False
    allowed_domains: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = ("https",)


@dataclass(frozen=True)
class FilesystemPolicy:
    allow_write: bool = True
    denied_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandPolicy:
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResourcePolicy:
    memory_mb: int = 256
    cpus: float = 0.5
    pids: int = 64
    docker_image: str = "python:3.12-slim"


@dataclass(frozen=True)
class Policy:
    name: str = "default"
    timeout_seconds: float = 15.0
    max_output_bytes: int = 65536
    max_steps: int = 20
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    filesystem: FilesystemPolicy = field(default_factory=FilesystemPolicy)
    commands: CommandPolicy = field(default_factory=CommandPolicy)
    resources: ResourcePolicy = field(default_factory=ResourcePolicy)

    def check_command(self, argv: list[str]) -> None:
        if not argv:
            raise PolicyDenied("empty command")
        executable = Path(argv[0]).name
        if executable in self.commands.deny or argv[0] in self.commands.deny:
            raise PolicyDenied(f"command denied: {executable}")
        if not self.commands.allow:
            raise PolicyDenied("no commands are allowed by policy")
        allowed = set(self.commands.allow)
        if executable not in allowed and argv[0] not in allowed:
            raise PolicyDenied(f"command not in allow list: {executable}")

    def check_write(self) -> None:
        if not self.filesystem.allow_write:
            raise PolicyDenied("filesystem writes are disabled by policy")

    def check_path_not_denied(self, relative_posix: str) -> None:
        relative_posix = relative_posix.removeprefix("./") or "."
        for pattern in self.filesystem.denied_globs:
            if path_matches_glob(relative_posix, pattern):
                raise PolicyDenied(f"path denied by policy: {relative_posix}")

    def check_http_url(self, url: str) -> None:
        if not self.network.enabled:
            raise PolicyDenied("network is disabled by policy")
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme not in {s.lower() for s in self.network.allowed_schemes}:
            raise PolicyDenied(f"URL scheme not allowed: {scheme or '(none)'}")
        if not host:
            raise PolicyDenied("URL is missing a hostname")
        if not self.network.allowed_domains:
            raise PolicyDenied("no domains are allowed by policy")
        if not _domain_allowed(host, self.network.allowed_domains):
            raise PolicyDenied(f"domain not allowed: {host}")


def path_matches_glob(relative_posix: str, pattern: str) -> bool:
    """Match a workspace-relative POSIX path against a deny glob.

    Supports `*` within a segment and `**` across segments. Also matches the
    basename so a pattern like `.env` still hides nested files named `.env`.
    """
    path = relative_posix.replace("\\", "/").lstrip("/")
    pat = pattern.replace("\\", "/").lstrip("/")
    if not path or not pat:
        return False
    regex = _glob_to_regex(pat)
    if re.fullmatch(regex, path):
        return True
    basename = path.rsplit("/", 1)[-1]
    if "/" not in pat and re.fullmatch(_glob_to_regex(pat), basename):
        return True
    # `**/.ssh/**` should also match `.ssh/id_rsa` at the workspace root.
    if pat.startswith("**/") and re.fullmatch(_glob_to_regex(pat[3:]), path):
        return True
    return fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(basename, pat)


def _glob_to_regex(pattern: str) -> str:
    parts: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            parts.append(".*")
            i += 2
            continue
        char = pattern[i]
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
        i += 1
    return "".join(parts)


def _domain_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    for entry in allowed:
        domain = entry.lower().lstrip(".")
        if host == domain or host.endswith("." + domain):
            return True
    return False


def load_policy(path: str | Path | None = None) -> Policy:
    policy_path = Path(path) if path is not None else DEFAULT_POLICY_RESOURCE
    if not policy_path.is_file():
        raise PolicyError(f"policy file not found: {policy_path}")
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in {policy_path}: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise PolicyError("policy root must be a mapping")
    return policy_from_dict(raw)


def policy_from_dict(raw: dict[str, Any]) -> Policy:
    network_raw = _mapping(raw.get("network"), "network")
    fs_raw = _mapping(raw.get("filesystem"), "filesystem")
    cmd_raw = _mapping(raw.get("commands"), "commands")
    res_raw = _mapping(raw.get("resources"), "resources")

    timeout = float(raw.get("timeout_seconds", 15))
    if timeout <= 0:
        raise PolicyError("timeout_seconds must be positive")
    max_output = int(raw.get("max_output_bytes", 65536))
    if max_output <= 0:
        raise PolicyError("max_output_bytes must be positive")
    max_steps = int(raw.get("max_steps", 20))
    if max_steps <= 0:
        raise PolicyError("max_steps must be positive")

    memory_mb = int(res_raw.get("memory_mb", 256))
    cpus = float(res_raw.get("cpus", 0.5))
    pids = int(res_raw.get("pids", 64))
    if memory_mb <= 0 or cpus <= 0 or pids <= 0:
        raise PolicyError("resource limits must be positive")

    return Policy(
        name=str(raw.get("name", "default")),
        timeout_seconds=timeout,
        max_output_bytes=max_output,
        max_steps=max_steps,
        network=NetworkPolicy(
            enabled=bool(network_raw.get("enabled", False)),
            allowed_domains=tuple(
                _string_list(network_raw.get("allowed_domains"), "allowed_domains")
            ),
            allowed_schemes=tuple(
                _string_list(network_raw.get("allowed_schemes", ["https"]), "allowed_schemes")
            ),
        ),
        filesystem=FilesystemPolicy(
            allow_write=bool(fs_raw.get("allow_write", True)),
            denied_globs=tuple(_string_list(fs_raw.get("denied_globs"), "denied_globs")),
        ),
        commands=CommandPolicy(
            allow=tuple(_string_list(cmd_raw.get("allow"), "commands.allow")),
            deny=tuple(_string_list(cmd_raw.get("deny"), "commands.deny")),
        ),
        resources=ResourcePolicy(
            memory_mb=memory_mb,
            cpus=cpus,
            pids=pids,
            docker_image=str(res_raw.get("docker_image", "python:3.12-slim")),
        ),
    )


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{name} must be a mapping")
    return value


def _string_list(value: Any, name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PolicyError(f"{name} must be a list of strings")
    return value
