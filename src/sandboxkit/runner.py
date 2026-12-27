"""Run an agent loop: observe, act, enforce policy, audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sandboxkit.agents.base import Agent, Observation
from sandboxkit.audit import AuditLog
from sandboxkit.paths import ensure_workspace
from sandboxkit.policy import Policy
from sandboxkit.sandbox import Sandbox
from sandboxkit.tools import ToolContext, execute_tool


@dataclass
class RunResult:
    run_id: str
    steps: int
    finished: bool
    final_message: str | None
    history: list[dict[str, Any]] = field(default_factory=list)
    audit_path: str | None = None


def run_agent(
    *,
    agent: Agent,
    policy: Policy,
    sandbox: Sandbox,
    workspace: Path,
    audit: AuditLog,
    task: str = "",
) -> RunResult:
    workspace = ensure_workspace(workspace)
    ctx = ToolContext(policy=policy, workspace=workspace, sandbox=sandbox)
    history: list[dict[str, Any]] = []
    observation = Observation(task=task or "Complete the scripted or requested task.", step=0)

    audit.emit(
        "run_start",
        agent=getattr(agent, "name", agent.__class__.__name__),
        backend=sandbox.name,
        policy=policy.name,
        workspace=str(workspace),
        task=observation.task,
        network_enabled=policy.network.enabled,
    )

    final_message: str | None = None
    finished = False
    steps_run = 0

    for step in range(1, policy.max_steps + 1):
        observation.step = step
        action = agent.next_action(observation)
        steps_run = step
        audit.emit(
            "agent_action",
            step=step,
            tool=action.tool,
            arguments=action.arguments,
            thought=action.thought,
            final_message=action.final_message,
        )

        if action.done:
            final_message = action.final_message
            finished = True
            break

        if not action.tool:
            final_message = "agent returned no tool and no final message"
            audit.emit("run_error", step=step, error=final_message)
            break

        result = execute_tool(ctx, action.tool, action.arguments)
        record = {
            "step": step,
            "tool": action.tool,
            "arguments": action.arguments,
            "ok": result.ok,
            "denied": result.denied,
            "output": result.output,
        }
        history.append(record)
        audit.emit(
            "tool_result",
            step=step,
            tool=action.tool,
            ok=result.ok,
            denied=result.denied,
            output=_clip(result.output, policy.max_output_bytes),
            details=result.details,
        )
        observation.last_tool = action.tool
        observation.last_result = result.output
        observation.last_ok = result.ok
        observation.history = history
    else:
        final_message = f"stopped after max_steps={policy.max_steps}"
        audit.emit("run_limit", max_steps=policy.max_steps)

    audit.emit(
        "run_end",
        steps=steps_run,
        finished=finished,
        final_message=final_message,
    )
    return RunResult(
        run_id=audit.run_id,
        steps=steps_run,
        finished=finished,
        final_message=final_message,
        history=history,
        audit_path=str(audit.path),
    )


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[sandboxkit: output truncated]"
