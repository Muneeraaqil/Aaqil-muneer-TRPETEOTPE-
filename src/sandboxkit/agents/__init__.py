"""Pluggable agents."""

from sandboxkit.agents.base import Agent, AgentAction, Observation
from sandboxkit.agents.openai_compat import OpenAICompatAgent
from sandboxkit.agents.scripted import ScriptedAgent

__all__ = [
    "Agent",
    "AgentAction",
    "Observation",
    "OpenAICompatAgent",
    "ScriptedAgent",
]
