"""REST adapters for hosted and local models, plus offline analysis."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from sentinelrca.config import Settings
from sentinelrca.llm.base import LLMClient
from sentinelrca.llm.prompts import get_prompt
from sentinelrca.llm.response_models import adaption_response_schema

_ADAPTION_COMPLETION_LIMITS = {
    "adaptive_tool_plan": 2048,
    "diagnose_rca": 8192,
    "recommend_remediation": 8192,
}


def _extract_json_block(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    fenced = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
    if fenced:
        cleaned = fenced.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


class OfflineLLMClient(LLMClient):
    """Zero-API-key client signaling the engine to use OfflineStructuralAnalyzer."""

    def __init__(self, model: str = "offline-structural-v1", seed: int = 42) -> None:
        super().__init__(provider="offline", model=model, temperature=0.0, seed=seed)

    def complete_json(self, prompt_name: str, user_payload: str) -> dict[str, Any] | None:
        return None


class HttpJSONLLMClient(LLMClient):
    """HTTP adapter for the configured model provider."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(
            provider=settings.llm_provider,
            model=settings.llm_model,
            temperature=settings.temperature,
            seed=settings.seed,
        )
        self.settings = settings

    def complete_json(self, prompt_name: str, user_payload: str) -> dict[str, Any] | None:
        self.usage.attempted_calls += 1
        self.usage.fallback_reason = None
        system = get_prompt("system_guardrails") + "\n\n" + get_prompt(prompt_name)
        try:
            if self.provider == "gemini":
                return self._call_gemini(system, user_payload)
            if self.provider == "openai":
                return self._call_openai(system, user_payload)
            if self.provider == "anthropic":
                return self._call_anthropic(system, user_payload)
            if self.provider == "ollama":
                return self._call_ollama(system, user_payload)
            if self.provider == "adaption":
                return self._call_adaption(prompt_name, system, user_payload)
        except Exception:
            self.usage.fallback_reason = "Provider request or response failed"
            return None
        return None

    def _call_gemini(self, system: str, user_payload: str) -> dict[str, Any] | None:
        key = self.settings.gemini_api_key
        if not key:
            self.usage.fallback_reason = "Provider credential unavailable"
            return None
        model = self.model if "gemini" in self.model else "gemini-2.5-flash"
        self.usage.model = model
        self.usage.model_version = model
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        body = {
            "system_instruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
            "generationConfig": {
                "temperature": self.temperature,
                "seed": self.seed,
                "responseMimeType": "application/json",
            },
        }
        with httpx.Client(timeout=self.request_timeout) as client:
            resp = client.post(url, params={"key": key}, json=body)
            resp.raise_for_status()
            data = resp.json()
        meta = data.get("usageMetadata", {})
        self.usage.record(
            int(meta.get("promptTokenCount", 0)),
            int(meta.get("candidatesTokenCount", 0)),
        )
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        return _extract_json_block(text)

    def _call_openai(self, system: str, user_payload: str) -> dict[str, Any] | None:
        key = self.settings.openai_api_key
        if not key:
            self.usage.fallback_reason = "Provider credential unavailable"
            return None
        model = self.model if self.model != "offline-structural-v1" else "gpt-4o-mini"
        return self._chat_completion(
            system, user_payload, model=model, key=key,
            url="https://api.openai.com/v1/chat/completions",
        )

    def _call_adaption(self, prompt_name: str, system: str, user_payload: str) -> dict[str, Any] | None:
        key = self.settings.adaption_api_key
        if not key or not key.strip():
            self.usage.fallback_reason = "Adaption API key unavailable"
            return None
        model = self.model if self.model != "offline-structural-v1" else "glm-5.3-flash"
        remaining = self.settings.max_tokens - self.usage.total_tokens
        if remaining <= 0:
            self.usage.fallback_reason = "Model token budget reached"
            return None
        options: dict[str, Any] = {
            "store": False,
            # Adaption counts reasoning tokens against the output limit. Keep
            # tool selection short and allow additional headroom for synthesis.
            "max_completion_tokens": min(_ADAPTION_COMPLETION_LIMITS[prompt_name], remaining),
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": prompt_name, "schema": adaption_response_schema(prompt_name), "strict": True},
            },
        }
        if model == "glm-5.3-flash":
            options["reasoning_effort"] = "none"
        return self._chat_completion(
            system, user_payload, model=model, key=key.strip(),
            url="https://api.prod.adaptionlabs.ai/api/v1/chat/completions",
            options=options,
        )

    def _chat_completion(
        self, system: str, user_payload: str, *,
        model: str, key: str, url: str, options: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        self.usage.model = model
        self.usage.model_version = model
        body = {
            "model": model,
            "temperature": self.temperature,
            "seed": self.seed,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_payload},
            ],
            **(options or {}),
        }
        with httpx.Client(timeout=self.request_timeout) as client:
            resp = client.post(
                url,
                headers={"Authorization": f"Bearer {key}"},
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
        u = data.get("usage", {})
        self.usage.record(int(u.get("prompt_tokens", 0)), int(u.get("completion_tokens", 0)))
        choice = data["choices"][0]
        if choice.get("finish_reason") == "length":
            self.usage.fallback_reason = "Model output reached the completion limit"
            return None
        text = choice["message"].get("content")
        parsed = _extract_json_block(text) if isinstance(text, str) else None
        if parsed is None:
            self.usage.fallback_reason = "Model response did not contain a JSON object"
        return parsed

    def _call_anthropic(self, system: str, user_payload: str) -> dict[str, Any] | None:
        key = self.settings.anthropic_api_key
        if not key:
            self.usage.fallback_reason = "Provider credential unavailable"
            return None
        model = self.model if "claude" in self.model else "claude-3-5-sonnet-latest"
        self.usage.model = model
        self.usage.model_version = model
        body = {
            "model": model,
            "max_tokens": 2048,
            "temperature": self.temperature,
            "system": system,
            "messages": [{"role": "user", "content": user_payload}],
        }
        with httpx.Client(timeout=self.request_timeout) as client:
            resp = client.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                json=body,
            )
            resp.raise_for_status()
            data = resp.json()
        u = data.get("usage", {})
        self.usage.record(int(u.get("input_tokens", 0)), int(u.get("output_tokens", 0)))
        text = data["content"][0]["text"]
        return _extract_json_block(text)

    def _call_ollama(self, system: str, user_payload: str) -> dict[str, Any] | None:
        model = self.model if self.model != "offline-structural-v1" else "llama3.1:8b"
        self.usage.model = model
        self.usage.model_version = model
        url = f"{self.settings.ollama_base_url.rstrip('/')}/api/chat"
        body = {
            "model": model,
            "stream": False,
            "format": "json",
            "options": {"temperature": self.temperature, "seed": self.seed},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user_payload},
            ],
        }
        with httpx.Client(timeout=self.request_timeout) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
        self.usage.record(int(data.get("prompt_eval_count", 0)), int(data.get("eval_count", 0)))
        return _extract_json_block(data.get("message", {}).get("content", ""))


def create_llm_client(settings: Settings) -> LLMClient:
    if settings.llm_provider == "offline":
        return OfflineLLMClient(model=settings.llm_model, seed=settings.seed)
    return HttpJSONLLMClient(settings)
