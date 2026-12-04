"""Clientes REST mínimos com tool calling para Anthropic, Gemini e OpenAI."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from cve_agent.agents.base import AgentError

TOOLS: list[dict[str, Any]] = [
    {
        "name": "read_file",
        "description": "Lê um arquivo de texto (caminho relativo ao repositório).",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "list_dir",
        "description": "Lista um diretório (relativo ao repositório).",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
    {
        "name": "grep",
        "description": "Busca um texto literal nos arquivos do repositório.",
        "parameters": {
            "type": "object",
            "properties": {"pattern": {"type": "string"}},
            "required": ["pattern"],
        },
    },
    {
        "name": "write_file",
        "description": "Cria/sobrescreve um arquivo com o conteúdo informado.",
        "parameters": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
    },
    {
        "name": "run_command",
        "description": "Executa um comando permitido (sem shell).",
        "parameters": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]

KEY_ENV = {"anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY", "openai": "OPENAI_API_KEY"}


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class Reply:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient(ABC):
    def __init__(self, http: httpx.AsyncClient, model: str, api_key: str) -> None:
        self.http, self.model, self._key = http, model, api_key

    async def _post(
        self, url: str, headers: dict[str, str], body: dict[str, Any]
    ) -> dict[str, Any]:
        try:
            r = await self.http.post(url, headers=headers, json=body, timeout=300)
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:  # não vazar a chave (S4)
            raise AgentError(f"API de IA respondeu HTTP {exc.response.status_code}") from None
        except httpx.HTTPError as exc:
            raise AgentError(f"falha de rede na API de IA: {type(exc).__name__}") from None
        data: dict[str, Any] = r.json()
        return data

    @abstractmethod
    def start(self, system: str, user: str) -> None: ...

    @abstractmethod
    async def step(self, results: list[tuple[ToolCall, str]] | None) -> Reply: ...


class AnthropicClient(LLMClient):
    def start(self, system: str, user: str) -> None:
        self.system = system
        self.messages: list[dict[str, Any]] = [{"role": "user", "content": user}]

    async def step(self, results: list[tuple[ToolCall, str]] | None) -> Reply:
        if results:
            self.messages.append(
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": c.id, "content": out}
                        for c, out in results
                    ],
                }
            )
        data = await self._post(
            "https://api.anthropic.com/v1/messages",
            {"x-api-key": self._key, "anthropic-version": "2023-06-01"},
            {
                "model": self.model,
                "max_tokens": 8192,
                "system": self.system,
                "messages": self.messages,
                "tools": [
                    {
                        "name": t["name"],
                        "description": t["description"],
                        "input_schema": t["parameters"],
                    }
                    for t in TOOLS
                ],
            },
        )
        blocks = data.get("content", [])
        self.messages.append({"role": "assistant", "content": blocks})
        return Reply(
            text="".join(b.get("text", "") for b in blocks if b.get("type") == "text"),
            tool_calls=[
                ToolCall(b["id"], b["name"], b.get("input") or {})
                for b in blocks
                if b.get("type") == "tool_use"
            ],
        )


class OpenAIClient(LLMClient):
    def start(self, system: str, user: str) -> None:
        self.messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ]

    async def step(self, results: list[tuple[ToolCall, str]] | None) -> Reply:
        for c, out in results or []:
            self.messages.append({"role": "tool", "tool_call_id": c.id, "content": out})
        data = await self._post(
            "https://api.openai.com/v1/chat/completions",
            {"Authorization": f"Bearer {self._key}"},
            {
                "model": self.model,
                "messages": self.messages,
                "tools": [{"type": "function", "function": t} for t in TOOLS],
            },
        )
        msg = data["choices"][0]["message"]
        self.messages.append(msg)
        calls = []
        for tc in msg.get("tool_calls") or []:
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except ValueError:
                args = {}
            calls.append(ToolCall(tc["id"], tc["function"]["name"], args))
        return Reply(text=msg.get("content") or "", tool_calls=calls)


class GeminiClient(LLMClient):
    def start(self, system: str, user: str) -> None:
        self.system = system
        self.contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": user}]}]

    async def step(self, results: list[tuple[ToolCall, str]] | None) -> Reply:
        if results:
            self.contents.append(
                {
                    "role": "user",
                    "parts": [
                        {"functionResponse": {"name": c.name, "response": {"result": out}}}
                        for c, out in results
                    ],
                }
            )
        data = await self._post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            {"x-goog-api-key": self._key},
            {
                "contents": self.contents,
                "systemInstruction": {"parts": [{"text": self.system}]},
                "tools": [{"functionDeclarations": TOOLS}],
            },
        )
        parts = (data.get("candidates") or [{}])[0].get("content", {}).get("parts", [])
        self.contents.append({"role": "model", "parts": parts})
        return Reply(
            text="".join(p.get("text", "") for p in parts),
            tool_calls=[
                ToolCall(
                    f"{p['functionCall']['name']}-{i}",
                    p["functionCall"]["name"],
                    p["functionCall"].get("args") or {},
                )
                for i, p in enumerate(parts)
                if "functionCall" in p
            ],
        )


def make_llm_client(
    provider: str, model: str, http: httpx.AsyncClient, env: dict[str, str] | None = None
) -> LLMClient:
    env = dict(os.environ) if env is None else env
    var = KEY_ENV[provider]
    key = env.get(var, "")
    if not key:
        raise AgentError(f"modo api com provedor '{provider}' exige a variável {var}")
    classes: dict[str, type[LLMClient]] = {
        "anthropic": AnthropicClient,
        "openai": OpenAIClient,
        "gemini": GeminiClient,
    }
    return classes[provider](http, model, key)
