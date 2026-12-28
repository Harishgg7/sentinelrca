"""Configuration, budgets, and reproducibility settings for SentinelRCA."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LLMProvider = Literal["offline", "gemini", "openai", "anthropic", "ollama", "adaption"]
OutcomeTarget = Literal["outcome_01", "outcome_02"]


def default_project_root() -> Path:
    """Resolve the repository root from package location or current working directory."""
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "pyproject.toml").exists():
        return candidate
    return Path.cwd()


class Settings(BaseSettings):
    """Runtime settings sourced from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINELRCA_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_provider: LLMProvider = "offline"
    llm_model: str = "offline-structural-v1"
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    seed: int = 42

    # Budgets (Rule 9: Time and cost budget)
    wall_clock_budget_seconds: int = Field(default=900, ge=10)
    max_tool_calls: int = Field(default=40, ge=5)
    max_llm_calls: int = Field(default=20, ge=1)
    max_tokens: int = Field(default=120000, ge=1000)

    # Feedback loop controls
    max_loops: int = Field(default=2, ge=0, le=5)
    loop_confidence_threshold: float = Field(default=0.62, ge=0.1, le=0.95)

    # External LLM provider credentials (read from standard env vars via config helper)
    gemini_api_key: str | None = Field(default=None, validation_alias="GEMINI_API_KEY", repr=False)
    openai_api_key: str | None = Field(default=None, validation_alias="OPENAI_API_KEY", repr=False)
    anthropic_api_key: str | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY", repr=False)
    adaption_api_key: str | None = Field(default=None, validation_alias="ADAPTION_API_KEY", repr=False)
    ollama_base_url: str = Field(default="http://localhost:11434", validation_alias="OLLAMA_BASE_URL")

    # Paths
    playbooks_dir: Path = Field(default_factory=lambda: default_project_root() / "playbooks")
    bundles_dir: Path = Field(default_factory=lambda: default_project_root() / "synthetic_incidents" / "bundles")
    artifacts_dir: Path = Field(default_factory=lambda: default_project_root() / "artifacts")
    decisions_dir: Path = Field(default_factory=lambda: default_project_root() / "artifacts" / "decisions")

    # Server
    host: str = "127.0.0.1"
    port: int = 8000
    webhook_token: SecretStr | None = Field(default=None, repr=False)

    def config_snapshot(self) -> dict[str, object]:
        """Return a secret-free reproducible config snapshot for audit packages."""
        return {
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "temperature": self.temperature,
            "seed": self.seed,
            "wall_clock_budget_seconds": self.wall_clock_budget_seconds,
            "max_tool_calls": self.max_tool_calls,
            "max_llm_calls": self.max_llm_calls,
            "max_tokens": self.max_tokens,
            "max_loops": self.max_loops,
            "loop_confidence_threshold": self.loop_confidence_threshold,
            "external_credentials_configured": {
                "gemini": bool(self.gemini_api_key),
                "openai": bool(self.openai_api_key),
                "anthropic": bool(self.anthropic_api_key),
                "adaption": bool(self.adaption_api_key),
                "ollama_base_url": self.ollama_base_url if self.llm_provider == "ollama" else None,
            },
        }
