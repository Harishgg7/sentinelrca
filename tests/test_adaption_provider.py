"""Exercise the Adaption adapter without a key, network access, or credits."""

import json

import httpx

from sentinelrca.config import Settings
from sentinelrca.llm.provider_adapter import create_llm_client


def test_adaption_request_and_usage(monkeypatch):
    def respond(request):
        assert str(request.url) == "https://api.prod.adaptionlabs.ai/api/v1/chat/completions"
        assert request.headers["Authorization"] == "Bearer test-credential"
        body = json.loads(request.content)
        assert body["model"] == "glm-5.3-flash"
        response_format = body["response_format"]
        assert response_format["type"] == "json_schema"
        assert response_format["json_schema"]["strict"] is True
        assert response_format["json_schema"]["schema"]["required"] == ["choice"]
        assert body["store"] is False
        assert body["reasoning_effort"] == "none"
        assert body["max_completion_tokens"] == 1000
        assert body["messages"][1]["content"] == "Synthetic test context"
        return httpx.Response(200, json={
            "usage": {"prompt_tokens": 42, "completion_tokens": 10},
            "choices": [{"message": {"content": '{"choice":null}'}}],
        })

    transport = httpx.MockTransport(respond)
    client_factory = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client_factory(transport=transport, **kwargs))
    monkeypatch.setenv("ADAPTION_API_KEY", "test-credential")
    settings = Settings(llm_provider="adaption", llm_model="offline-structural-v1", max_tokens=1000)
    client = create_llm_client(settings)
    assert client.complete_json("adaptive_tool_plan", "Synthetic test context") == {"choice": None}
    assert client.usage.attempted_calls == client.usage.llm_calls == 1
    assert client.usage.total_tokens == 52
    assert "test-credential" not in json.dumps(settings.config_snapshot())


def test_truncated_adaption_diagnosis_is_not_accepted(monkeypatch):
    def respond(request):
        body = json.loads(request.content)
        assert body["max_completion_tokens"] == 8192
        schema = body["response_format"]["json_schema"]["schema"]
        assert schema["required"] == ["causal_chain"]
        citation = schema["$defs"]["ModelCitation"]
        assert citation["required"] == ["evidence_id", "line"]
        assert citation["properties"]["line"]["type"] == "integer"
        return httpx.Response(200, json={
            "usage": {"prompt_tokens": 42, "completion_tokens": 8192},
            "choices": [{"finish_reason": "length", "message": {"content": '{"causal_chain": []}'}}],
        })

    transport = httpx.MockTransport(respond)
    client_factory = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client_factory(transport=transport, **kwargs))
    client = create_llm_client(Settings(llm_provider="adaption", adaption_api_key="test-credential"))
    assert client.complete_json("diagnose_rca", "Synthetic test context") is None
    assert client.usage.fallback_reason == "Model output reached the completion limit"


def test_adaption_without_key_falls_back(monkeypatch):
    monkeypatch.setenv("ADAPTION_API_KEY", "")
    client = create_llm_client(Settings(llm_provider="adaption"))
    assert client.complete_json("adaptive_tool_plan", "Synthetic test context") is None
    assert client.usage.llm_calls == 0
    assert client.usage.fallback_reason == "Adaption API key unavailable"
