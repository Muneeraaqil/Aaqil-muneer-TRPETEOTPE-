"""Minimal OpenAI-compatible chat agent using the standard library."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from sandboxkit.agents.base import AgentAction, Observation
from sandboxkit.errors import AgentError
from sandboxkit.tools import TOOL_SCHEMAS

SYSTEM_PROMPT = """You are an experimental agent running inside sandboxkit.
You can only affect the world through the provided tools. Stay inside the
workspace. If a tool is denied, do not retry the same denied action.
When the task is finished, reply with a short final message and no tool call.
"""


class OpenAICompatAgent:
    name = "openai"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY")
        if not self.api_key:
            raise AgentError(
                "OPENAI_API_KEY is not set. Use --agent scripted for offline runs."
            )
        self.base_url = (
            base_url
            or os.environ.get("OPENAI_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")
        self.model = model or os.environ.get("OPENAI_MODEL") or "gpt-4o-mini"
        self.timeout_seconds = timeout_seconds
        self._messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]

    def next_action(self, observation: Observation) -> AgentAction:
        if observation.step == 1:
            self._messages.append({"role": "user", "content": observation.task})
        elif observation.last_tool is not None:
            self._messages.append(
                {
                    "role": "user",
                    "content": (
                        f"Tool {observation.last_tool} "
                        f"{'succeeded' if observation.last_ok else 'failed'}:\n"
                        f"{observation.last_result}"
                    ),
                }
            )

        payload = {
            "model": self.model,
            "messages": self._messages,
            "tools": TOOL_SCHEMAS,
            "tool_choice": "auto",
        }
        data = self._post("/chat/completions", payload)
        try:
            choice = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AgentError(f"unexpected API response: {data!r}") from exc

        self._messages.append(choice)
        tool_calls = choice.get("tool_calls") or []
        if tool_calls:
            call = tool_calls[0]
            function = call.get("function") or {}
            name = function.get("name")
            raw_args = function.get("arguments") or "{}"
            try:
                arguments = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError as exc:
                raise AgentError(f"model returned invalid tool arguments: {raw_args}") from exc
            if not isinstance(arguments, dict):
                raise AgentError("tool arguments must be a JSON object")
            return AgentAction(
                tool=str(name),
                arguments=arguments,
                thought=choice.get("content"),
            )

        content = choice.get("content") or "done"
        return AgentAction(final_message=str(content), thought=str(content))

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + path,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise AgentError(f"API HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise AgentError(f"API request failed: {exc.reason}") from exc
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise AgentError("API returned non-JSON") from exc
        if not isinstance(parsed, dict):
            raise AgentError("API returned a non-object JSON body")
        return parsed
