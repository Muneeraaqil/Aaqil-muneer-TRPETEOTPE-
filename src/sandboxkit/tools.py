"""Tool implementations executed by the harness, never by the agent directly."""

from __future__ import annotations

import json
import shlex
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from sandboxkit.errors import PolicyDenied, SandboxError
from sandboxkit.paths import relative_to_workspace, resolve_in_workspace
from sandboxkit.policy import Policy
from sandboxkit.sandbox import Sandbox

ToolFn = Callable[["ToolContext", dict[str, Any]], "ToolResult"]


@dataclass
class ToolContext:
    policy: Policy
    workspace: Path
    sandbox: Sandbox


@dataclass
class ToolResult:
    ok: bool
    output: str
    denied: bool = False
    details: dict[str, Any] | None = None


def execute_tool(ctx: ToolContext, name: str, arguments: dict[str, Any]) -> ToolResult:
    handler = TOOLS.get(name)
    if handler is None:
        return ToolResult(ok=False, output=f"unknown tool: {name}", denied=True)
    try:
        return handler(ctx, arguments)
    except PolicyDenied as exc:
        return ToolResult(ok=False, output=str(exc), denied=True)
    except SandboxError as exc:
        return ToolResult(ok=False, output=str(exc), denied=False)


def tool_shell(ctx: ToolContext, arguments: dict[str, Any]) -> ToolResult:
    argv = _argv_from_arguments(arguments)
    ctx.policy.check_command(argv)
    result = ctx.sandbox.run(argv, ctx.policy, ctx.workspace)
    payload = {
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "backend": result.backend,
    }
    ok = result.returncode == 0 and not result.timed_out
    return ToolResult(ok=ok, output=json.dumps(payload), details=payload)


def tool_read_file(ctx: ToolContext, arguments: dict[str, Any]) -> ToolResult:
    path = _require_str(arguments, "path")
    resolved = resolve_in_workspace(ctx.workspace, path)
    rel = relative_to_workspace(ctx.workspace, resolved)
    ctx.policy.check_path_not_denied(rel)
    if not resolved.is_file():
        return ToolResult(ok=False, output=f"not a file: {rel}")
    data = resolved.read_bytes()
    truncated = len(data) > ctx.policy.max_output_bytes
    text = data[: ctx.policy.max_output_bytes].decode("utf-8", errors="replace")
    if truncated:
        text += "\n[sandboxkit: output truncated]"
    return ToolResult(ok=True, output=text, details={"path": rel, "truncated": truncated})


def tool_write_file(ctx: ToolContext, arguments: dict[str, Any]) -> ToolResult:
    ctx.policy.check_write()
    path = _require_str(arguments, "path")
    content = arguments.get("content", "")
    if not isinstance(content, str):
        raise PolicyDenied("content must be a string")
    encoded = content.encode("utf-8")
    if len(encoded) > ctx.policy.max_output_bytes:
        raise PolicyDenied("write exceeds max_output_bytes")
    resolved = resolve_in_workspace(ctx.workspace, path)
    rel = relative_to_workspace(ctx.workspace, resolved)
    ctx.policy.check_path_not_denied(rel)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    # Re-check after mkdir in case a parent was swapped for a symlink.
    resolved = resolve_in_workspace(ctx.workspace, path)
    resolved.write_text(content, encoding="utf-8")
    return ToolResult(ok=True, output=f"wrote {rel}", details={"path": rel, "bytes": len(encoded)})


def tool_list_dir(ctx: ToolContext, arguments: dict[str, Any]) -> ToolResult:
    path = arguments.get("path", ".")
    if not isinstance(path, str):
        raise PolicyDenied("path must be a string")
    resolved = resolve_in_workspace(ctx.workspace, path)
    rel = relative_to_workspace(ctx.workspace, resolved)
    ctx.policy.check_path_not_denied(rel)
    if not resolved.is_dir():
        return ToolResult(ok=False, output=f"not a directory: {rel}")
    entries = []
    for child in sorted(resolved.iterdir(), key=lambda p: p.name):
        child_rel = relative_to_workspace(ctx.workspace, child)
        try:
            ctx.policy.check_path_not_denied(child_rel)
        except PolicyDenied:
            continue
        kind = "dir" if child.is_dir() else "file"
        entries.append({"name": child.name, "type": kind})
    return ToolResult(ok=True, output=json.dumps(entries), details={"path": rel})


def tool_http_get(ctx: ToolContext, arguments: dict[str, Any]) -> ToolResult:
    url = _require_str(arguments, "url")
    ctx.policy.check_http_url(url)
    parsed = urlparse(url)
    if parsed.username or parsed.password:
        raise PolicyDenied("URLs with credentials are not allowed")
    request = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "sandboxkit/0.1 (experimental harness)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=ctx.policy.timeout_seconds) as response:
            raw = response.read(ctx.policy.max_output_bytes + 1)
            truncated = len(raw) > ctx.policy.max_output_bytes
            body = raw[: ctx.policy.max_output_bytes].decode("utf-8", errors="replace")
            payload = {
                "status": getattr(response, "status", None),
                "url": url,
                "truncated": truncated,
                "body": body,
            }
            return ToolResult(ok=True, output=json.dumps(payload), details=payload)
    except urllib.error.HTTPError as exc:
        return ToolResult(ok=False, output=f"HTTP {exc.code} for {url}")
    except urllib.error.URLError as exc:
        return ToolResult(ok=False, output=f"request failed: {exc.reason}")
    except TimeoutError:
        return ToolResult(ok=False, output=f"request timed out: {url}")


TOOLS: dict[str, ToolFn] = {
    "shell": tool_shell,
    "read_file": tool_read_file,
    "write_file": tool_write_file,
    "list_dir": tool_list_dir,
    "http_get": tool_http_get,
}

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "shell",
            "description": "Run an allow-listed command in the workspace. Pass argv as a list.",
            "parameters": {
                "type": "object",
                "properties": {
                    "argv": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Command and arguments, e.g. [\"ls\", \"-la\"]",
                    },
                    "command": {
                        "type": "string",
                        "description": (
                            "Optional shell-like string; split with shlex, "
                            "never executed via a shell."
                        ),
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a UTF-8 file inside the workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a UTF-8 file inside the workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_dir",
            "description": "List a directory inside the workspace.",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_get",
            "description": "HTTP GET a URL if network policy allows the domain.",
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        },
    },
]


def _require_str(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value:
        raise PolicyDenied(f"{key} must be a non-empty string")
    return value


def _argv_from_arguments(arguments: dict[str, Any]) -> list[str]:
    if "argv" in arguments:
        argv = arguments["argv"]
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(item, str) for item in argv)
        ):
            raise PolicyDenied("argv must be a non-empty list of strings")
        return argv
    command = arguments.get("command")
    if isinstance(command, str) and command.strip():
        try:
            argv = shlex.split(command)
        except ValueError as exc:
            raise PolicyDenied(f"could not parse command: {exc}") from exc
        if not argv:
            raise PolicyDenied("empty command")
        return argv
    raise PolicyDenied("shell requires argv or command")
