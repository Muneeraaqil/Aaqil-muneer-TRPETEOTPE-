"""Agent protocol used by the runner."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class Observation:
    task: str
    step: int
    last_tool: str | None = None
    last_result: str | None = None
    last_ok: bool | None = None
    history: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class AgentAction:
    tool: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    thought: str | None = None
    final_message: str | None = None

    @property
    def done(self) -> bool:
        return self.final_message is not None and self.tool is None


class Agent(Protocol):
    name: str

    def next_action(self, observation: Observation) -> AgentAction:
        """Return the next tool call, or a final message to stop."""
