from __future__ import annotations

import json
from typing import Any

import pytest

from sandboxkit.agents.base import Observation
from sandboxkit.agents.openai_compat import OpenAICompatAgent
from sandboxkit.errors import AgentError


def test_openai_agent_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(AgentError, match="OPENAI_API_KEY"):
        OpenAICompatAgent()


def test_openai_agent_parses_tool_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    def fake_post(self: OpenAICompatAgent, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert path == "/chat/completions"
        assert payload["tools"]
        return {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "list_dir",
                                    "arguments": json.dumps({"path": "."}),
                                },
                            }
                        ],
                    }
                }
            ]
        }

    monkeypatch.setattr(OpenAICompatAgent, "_post", fake_post)
    agent = OpenAICompatAgent(api_key="test-key")
    action = agent.next_action(Observation(task="list files", step=1))
    assert action.tool == "list_dir"
    assert action.arguments == {"path": "."}
