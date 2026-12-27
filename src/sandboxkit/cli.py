"""Command-line interface for sandboxkit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sandboxkit import __version__
from sandboxkit.agents.openai_compat import OpenAICompatAgent
from sandboxkit.agents.scripted import ScriptedAgent
from sandboxkit.audit import AuditLog
from sandboxkit.errors import AgentError, PolicyError, SandboxError, SandboxKitError
from sandboxkit.policy import load_policy
from sandboxkit.runner import run_agent
from sandboxkit.sandbox import docker_available, select_backend


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "policy":
            return _cmd_policy(args)
        if args.command == "backends":
            return _cmd_backends()
        if args.command == "audit":
            return _cmd_audit(args)
        parser.print_help()
        return 2
    except SandboxKitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sandboxkit",
        description=(
            "Experimental harness that runs agent tool calls under a policy. "
            "Not a production security boundary."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sandboxkit {__version__}")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="Run an agent against a workspace")
    run.add_argument("--policy", default=None, help="Policy YAML (default: bundled policy)")
    run.add_argument("--workspace", default="./workspace", help="Workspace directory")
    run.add_argument(
        "--backend",
        choices=("auto", "local", "docker"),
        default="auto",
        help="Isolation backend (default: auto)",
    )
    run.add_argument(
        "--agent",
        choices=("scripted", "openai"),
        default="scripted",
        help="Agent implementation",
    )
    run.add_argument("--script", help="YAML/JSON script for the scripted agent")
    run.add_argument("--task", default="", help="Task text for the OpenAI-compatible agent")
    run.add_argument("--model", default=None, help="Model name for the OpenAI-compatible agent")
    run.add_argument("--audit", default="./sandboxkit-audit.jsonl", help="JSONL audit log path")
    run.add_argument("--json", action="store_true", help="Print the run result as JSON")

    policy = sub.add_parser("policy", help="Inspect a policy file")
    policy_sub = policy.add_subparsers(dest="policy_command")
    validate = policy_sub.add_parser("validate", help="Validate a policy file")
    validate.add_argument("path", nargs="?", default=None)

    sub.add_parser("backends", help="Show which isolation backends are available")

    audit = sub.add_parser("audit", help="Print a JSONL audit log")
    audit.add_argument("path")

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    sandbox = select_backend(args.backend)
    if sandbox.name == "local":
        print(
            "warning: local backend enforces policy in-process; it is not a security sandbox. "
            "Prefer --backend docker when Docker is available.",
            file=sys.stderr,
        )

    if args.agent == "scripted":
        if not args.script:
            raise AgentError("--script is required for the scripted agent")
        agent = ScriptedAgent.from_file(args.script)
        task = args.task or f"Replay script {args.script}"
    else:
        if not args.task:
            raise AgentError("--task is required for the openai agent")
        agent = OpenAICompatAgent(model=args.model)
        task = args.task

    workspace = Path(args.workspace)
    audit = AuditLog(Path(args.audit))
    result = run_agent(
        agent=agent,
        policy=policy,
        sandbox=sandbox,
        workspace=workspace,
        audit=audit,
        task=task,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "run_id": result.run_id,
                    "steps": result.steps,
                    "finished": result.finished,
                    "final_message": result.final_message,
                    "audit_path": result.audit_path,
                    "history": result.history,
                },
                indent=2,
            )
        )
    else:
        print(f"run_id: {result.run_id}")
        print(f"backend: {sandbox.name}")
        print(f"steps: {result.steps}")
        print(f"finished: {result.finished}")
        print(f"final: {result.final_message}")
        print(f"audit: {result.audit_path}")
        for item in result.history:
            status = "denied" if item["denied"] else ("ok" if item["ok"] else "error")
            print(f"  [{item['step']}] {item['tool']}: {status}")
    return 0 if result.finished else 1


def _cmd_policy(args: argparse.Namespace) -> int:
    if args.policy_command != "validate":
        raise PolicyError("usage: sandboxkit policy validate [path]")
    policy = load_policy(args.path)
    print(f"policy {policy.name!r} is valid")
    print(f"  timeout_seconds: {policy.timeout_seconds}")
    print(f"  network.enabled: {policy.network.enabled}")
    print(f"  commands.allow: {', '.join(policy.commands.allow) or '(none)'}")
    return 0


def _cmd_backends() -> int:
    print("local: available (policy enforcement only, not a security boundary)")
    if docker_available():
        print("docker: available")
    else:
        print("docker: unavailable")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if not path.is_file():
        raise SandboxError(f"audit log not found: {path}")
    sys.stdout.write(path.read_text(encoding="utf-8"))
    return 0
