"""Abstract LLMClient interface and token/cost/call tracker."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class LLMUsageTracker:
    provider: str
    model: str
    model_version: str
    llm_calls: int = 0
    attempted_calls: int = 0
    fallback_reason: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    external_services: list[str] = field(default_factory=list)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def record(self, prompt_tokens: int, completion_tokens: int, cost_usd: float = 0.0) -> None:
        self.llm_calls += 1
        self.prompt_tokens += prompt_tokens
        self.completion_tokens += completion_tokens
        self.estimated_cost_usd = round(self.estimated_cost_usd + cost_usd, 6)


class LLMClient(ABC):
    """Unified interface implemented by Gemini, OpenAI, Anthropic, Ollama, and Offline adapters."""

    def __init__(self, provider: str, model: str, temperature: float = 0.0, seed: int = 42) -> None:
        self.provider = provider
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.request_timeout = 45.0
        self.usage = LLMUsageTracker(
            provider=provider,
            model=model,
            model_version=model,
            external_services=[] if provider == "offline" else [f"llm:{provider}"],
        )

    @abstractmethod
    def complete_json(self, prompt_name: str, user_payload: str) -> dict[str, Any] | None:
        """Return parsed JSON dict or None to signal deterministic fallback."""
