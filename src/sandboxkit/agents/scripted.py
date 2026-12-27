"""Offline agent that replays a YAML/JSON script of tool calls."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from sandboxkit.agents.base import AgentAction, Observation
from sandboxkit.errors import AgentError


class ScriptedAgent:
    name = "scripted"

    def __init__(self, steps: list[dict[str, Any]]) -> None:
        if not steps:
            raise AgentError("scripted agent needs at least one step")
        self._steps = steps
        self._index = 0

    @classmethod
    def from_file(cls, path: str | Path) -> ScriptedAgent:
        script_path = Path(path)
        if not script_path.is_file():
            raise AgentError(f"script not found: {script_path}")
        text = script_path.read_text(encoding="utf-8")
        try:
            if script_path.suffix.lower() == ".json":
                raw = json.loads(text)
            else:
                raw = yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            raise AgentError(f"invalid script {script_path}: {exc}") from exc
        steps = raw["steps"] if isinstance(raw, dict) and "steps" in raw else raw
        if not isinstance(steps, list):
            raise AgentError("script must be a list of steps or a mapping with 'steps'")
        return cls(steps)

    def next_action(self, observation: Observation) -> AgentAction:
        if self._index >= len(self._steps):
            return AgentAction(final_message="script complete")
        step = self._steps[self._index]
        self._index += 1
        if not isinstance(step, dict):
            raise AgentError(f"script step {self._index} must be a mapping")
        if "done" in step or step.get("final_message"):
            message = step.get("done") or step.get("final_message") or "done"
            return AgentAction(thought=step.get("thought"), final_message=str(message))
        tool = step.get("tool")
        if not isinstance(tool, str) or not tool:
            raise AgentError(f"script step {self._index} is missing 'tool'")
        arguments = step.get("args") or step.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise AgentError(f"script step {self._index} arguments must be a mapping")
        return AgentAction(tool=tool, arguments=arguments, thought=step.get("thought"))
