"""
Nodecode Provider (Cyber v1 OpenAI-compatible API).
Docs: https://nodecode.ai/docs/cyber
"""

from __future__ import annotations

import json
import os
import uuid
from typing import Any

from openai import OpenAI, OpenAIError

from utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_BASE_URL = "https://api.nodecode.ai/v1"
DEFAULT_MODEL = "nodecode-cyber-v1"
_SYSTEM = (
    "You are a security expert specializing in penetration testing "
    "and vulnerability research."
)


class NodecodeProvider:
    """Nodecode API provider (OpenAI-compatible, Cyber v1)."""

    def __init__(self, config: dict[str, Any]):
        """Initialize Nodecode provider."""
        self.config = config or {}
        raw_key = (self.config.get("api_key") or "").strip()
        self.api_key = raw_key or (os.environ.get("NODECODE_API_KEY") or "").strip()
        self.model = (self.config.get("model") or "").strip() or DEFAULT_MODEL
        self.temperature = float(self.config.get("temperature", 0.7))
        self.max_tokens = int(self.config.get("max_tokens", 2000) or 2000)
        self.base_url = (self.config.get("base_url") or "").strip() or DEFAULT_BASE_URL
        self.timeout = float(self.config.get("timeout", 60) or 60)

        if (
            not self.api_key
            or self.api_key.startswith("your-")
            or self.api_key.startswith("sk-nc-your")
            or self.api_key.startswith("${")
            or "your-nodecode-api-key-here" in self.api_key
        ):
            raise ValueError("Nodecode API key not provided or still a placeholder")

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.timeout,
        )

    def list_models(self) -> list[str]:
        """Return available model IDs from Nodecode, with Cyber v1 fallback."""
        try:
            resp = self.client.models.list()
            ids = [m.id for m in getattr(resp, "data", []) if getattr(m, "id", None)]
            return sorted(set(ids)) or [DEFAULT_MODEL]
        except (OpenAIError, OSError, RuntimeError, ValueError) as e:
            logger.debug(f"Nodecode models.list failed ({e}); returning default model")
            return [DEFAULT_MODEL]

    def generate(self, prompt: str, **kwargs: Any) -> str:
        """
        Generate response using Nodecode.

        Args:
            prompt: Input prompt
            **kwargs: Additional arguments (model, temperature, max_tokens, system)

        Returns:
            Generated response
        """
        system = kwargs.get("system") or _SYSTEM
        try:
            response = self.client.chat.completions.create(
                model=kwargs.get("model", self.model),
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                temperature=kwargs.get("temperature", self.temperature),
                max_tokens=kwargs.get("max_tokens", self.max_tokens),
            )

            if not response.choices:
                return ""

            return response.choices[0].message.content or ""

        except Exception as e:
            logger.error(f"Nodecode generation error: {e}")
            raise

    def generate_with_tools(
        self,
        prompt: str,
        tools: list[Any],
        messages: list[dict[str, Any]] | None = None,
        tool_results: list[dict[str, Any]] | None = None,
        system: str | None = None,
        **kwargs: Any,
    ):
        """Run one tool-calling round using OpenAI-compatible function calling."""
        from ai_providers.tool_runtime import (
            ToolCall,
            ToolRoundResult,
            normalize_tools,
            parse_json_args,
        )

        model = kwargs.get("model") or self.model
        temperature = kwargs.get("temperature", self.temperature)
        max_tokens = int(kwargs.get("max_tokens", self.max_tokens) or self.max_tokens)
        system = system or _SYSTEM
        specs = normalize_tools(tools)
        openai_tools = [s.to_openai() for s in specs]

        if messages is None:
            messages = [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ]
        else:
            messages = list(messages)

        if tool_results:
            for tr in tool_results:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tr.get("id") or "",
                        "content": tr.get("content") or "",
                    }
                )

        try:
            response = self.client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                tools=openai_tools,
                tool_choice=kwargs.get("tool_choice", "auto"),
            )
        except Exception as e:
            logger.error(f"Nodecode tool call error: {e}")
            raise

        if not response.choices:
            result = ToolRoundResult(
                text="",
                tool_calls=[],
                raw={"messages": messages, "response": response},
                finish_reason="",
            )
            result.messages = messages  # type: ignore[attr-defined]
            return result

        choice = response.choices[0]
        msg = getattr(choice, "message", None)
        finish = getattr(choice, "finish_reason", "") or ""
        text = (getattr(msg, "content", None) or "") if msg is not None else ""
        text = text.strip() if isinstance(text, str) else ""

        raw_calls = getattr(msg, "tool_calls", None) if msg is not None else None
        tool_calls: list[ToolCall] = []
        if raw_calls:
            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": getattr(msg, "content", None),
                "tool_calls": [],
            }
            reasoning = getattr(msg, "reasoning_content", None)
            if isinstance(reasoning, str) and reasoning:
                assistant_msg["reasoning_content"] = reasoning

            for tc in raw_calls:
                tc_id = getattr(tc, "id", None) or str(uuid.uuid4())
                fn = getattr(tc, "function", None)
                name = getattr(fn, "name", None) if fn is not None else None
                args_raw = getattr(fn, "arguments", None) if fn is not None else "{}"
                if name is None and isinstance(tc, dict):
                    tc_id = tc.get("id") or tc_id
                    fn = tc.get("function") or {}
                    name = fn.get("name")
                    args_raw = fn.get("arguments")
                args = parse_json_args(args_raw)
                tool_calls.append(ToolCall(id=tc_id, name=name or "", arguments=args))
                assistant_msg["tool_calls"].append(
                    {
                        "id": tc_id,
                        "type": "function",
                        "function": {
                            "name": name or "",
                            "arguments": args_raw
                            if isinstance(args_raw, str)
                            else json.dumps(args),
                        },
                    }
                )
            messages.append(assistant_msg)

        result = ToolRoundResult(
            text=text,
            tool_calls=tool_calls,
            raw={"messages": messages, "response": response},
            finish_reason=str(finish),
        )
        result.messages = messages  # type: ignore[attr-defined]
        return result
