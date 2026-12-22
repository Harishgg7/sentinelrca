"""Keep the default test suite independent of the developer's local demo settings."""

import pytest


@pytest.fixture(autouse=True)
def use_offline_provider_by_default(monkeypatch):
    monkeypatch.setenv("SENTINELRCA_LLM_PROVIDER", "offline")
    monkeypatch.setenv("SENTINELRCA_LLM_MODEL", "offline-structural-v1")
    monkeypatch.setenv("ADAPTION_API_KEY", "")
