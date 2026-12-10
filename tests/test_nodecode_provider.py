"""Nodecode completion provider unit tests (mocked SDK)."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


def test_nodecode_generate_chat(monkeypatch):
    from ai_providers import nodecode_provider as mod

    fake_client = MagicMock()
    msg = MagicMock()
    msg.content = "payload list here"
    choice = MagicMock()
    choice.message = msg
    fake_resp = MagicMock()
    fake_resp.choices = [choice]
    fake_client.chat.completions.create.return_value = fake_resp

    class FakeOpenAI:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __getattr__(self, name):
            return getattr(fake_client, name)

    monkeypatch.setattr(mod, "OpenAI", FakeOpenAI, raising=False)

    p = mod.NodecodeProvider(
        {
            "api_key": "sk-nc-test-key-not-placeholder",
            "model": "nodecode-cyber-v1",
            "max_tokens": 100,
        }
    )
    out = p.generate("give me sqli payloads")
    assert "payload" in out.lower()
    assert fake_client.chat.completions.create.called

    call_kwargs = fake_client.chat.completions.create.call_args.kwargs
    assert call_kwargs["model"] == "nodecode-cyber-v1"
    assert call_kwargs["max_tokens"] == 100


def test_nodecode_rejects_placeholder_and_missing_key(monkeypatch):
    from ai_providers.nodecode_provider import NodecodeProvider

    monkeypatch.delenv("NODECODE_API_KEY", raising=False)

    for bad_key in [
        "",
        "your-nodecode-api-key-here",
        "sk-nc-your-nodecode-api-key-here",
        "${NODECODE_API_KEY}",
    ]:
        with pytest.raises(ValueError):
            NodecodeProvider({"api_key": bad_key, "model": "nodecode-cyber-v1"})


def test_nodecode_env_var_fallback(monkeypatch):
    from ai_providers import nodecode_provider as mod

    captured = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(mod, "OpenAI", FakeOpenAI)
    monkeypatch.setenv("NODECODE_API_KEY", "sk-nc-from-env-test")

    p = mod.NodecodeProvider({})
    assert p.api_key == "sk-nc-from-env-test"
    assert captured["api_key"] == "sk-nc-from-env-test"
    assert captured["base_url"] == "https://api.nodecode.ai/v1"


def test_nodecode_config_defaults(monkeypatch):
    from ai_providers import nodecode_provider as mod

    monkeypatch.setattr(mod, "OpenAI", lambda **kwargs: MagicMock(**kwargs))

    p = mod.NodecodeProvider({"api_key": "sk-nc-valid-test-key"})
    assert p.base_url == "https://api.nodecode.ai/v1"
    assert p.model == "nodecode-cyber-v1"
    assert p.temperature == 0.7
    assert p.max_tokens == 2000
    assert p.timeout == 60.0
    assert p.client is not None


def test_nodecode_custom_base_url_and_model(monkeypatch):
    from ai_providers import nodecode_provider as mod

    monkeypatch.setattr(mod, "OpenAI", lambda **kwargs: MagicMock(**kwargs))

    p = mod.NodecodeProvider(
        {
            "api_key": "sk-nc-valid-test-key",
            "base_url": "https://custom.nodecode.example/v1",
            "model": "nodecode-cyber-v1",
            "timeout": 45,
        }
    )
    assert p.base_url == "https://custom.nodecode.example/v1"
    assert p.model == "nodecode-cyber-v1"
    assert p.timeout == 45.0


def test_nodecode_empty_choices_returns_empty_string(monkeypatch):
    from ai_providers import nodecode_provider as mod

    fake_client = MagicMock()
    fake_resp = MagicMock()
    fake_resp.choices = []
    fake_client.chat.completions.create.return_value = fake_resp
    monkeypatch.setattr(mod, "OpenAI", lambda **kwargs: fake_client)

    p = mod.NodecodeProvider({"api_key": "sk-nc-valid-test-key"})
    assert p.generate("test prompt") == ""


def test_nodecode_generate_error(monkeypatch):
    from ai_providers import nodecode_provider as mod

    fake_client = MagicMock()
    fake_client.chat.completions.create.side_effect = RuntimeError("API error")
    monkeypatch.setattr(mod, "OpenAI", lambda **kwargs: fake_client)

    p = mod.NodecodeProvider({"api_key": "sk-nc-valid-test-key"})
    with pytest.raises(RuntimeError, match="API error"):
        p.generate("test prompt")


def test_provider_manager_initializes_nodecode_and_tools(monkeypatch):
    from ai_providers import nodecode_provider as mod
    from ai_providers.provider_manager import AIProviderManager
    from ai_providers.tool_runtime import ToolSpec

    fake_client = MagicMock()

    # Round 1: tool call, Round 2: final answer
    tc = MagicMock()
    tc.id = "call_1"
    tc.function.name = "lookup_cve"
    tc.function.arguments = '{"cve_id": "CVE-2024-0001"}'
    msg1 = MagicMock()
    msg1.content = None
    msg1.reasoning_content = None
    msg1.tool_calls = [tc]
    resp1 = MagicMock(choices=[MagicMock(message=msg1, finish_reason="tool_calls")])

    msg2 = MagicMock()
    msg2.content = "CVE-2024-0001 CVSS 9.8"
    msg2.reasoning_content = None
    msg2.tool_calls = None
    resp2 = MagicMock(choices=[MagicMock(message=msg2, finish_reason="stop")])

    fake_client.chat.completions.create.side_effect = [resp1, resp2]
    monkeypatch.setattr(mod, "OpenAI", lambda **kwargs: fake_client)

    cfg = {
        "ai_providers": {
            "nodecode": {
                "enabled": True,
                "api_key": "sk-nc-valid-test-key",
                "model": "nodecode-cyber-v1",
            }
        },
        "scanner": {"ai_provider": "nodecode"},
    }

    manager = AIProviderManager(cfg)
    assert "nodecode" in manager.get_available_providers()
    assert manager._active_name == "nodecode"
    assert manager.supports_tools("nodecode") is True

    tools = [
        ToolSpec(
            "lookup_cve",
            "Lookup CVE details",
            {"type": "object", "properties": {"cve_id": {"type": "string"}}},
        )
    ]
    out = manager.generate_with_tools(
        "Assess CVE-2024-0001",
        tools=tools,
        handlers={"lookup_cve": lambda cve_id: {"id": cve_id, "cvss": 9.8}},
    )
    assert "9.8" in out
    assert fake_client.chat.completions.create.call_count == 2


def test_onboard_build_config_nodecode():
    from utils.onboard import build_config

    cfg = build_config(
        provider_key="nodecode",
        api_key="sk-nc-test",
        target_url="https://example.com",
    )
    assert cfg["scanner"]["ai_provider"] == "nodecode"
    nc = cfg["ai_providers"]["nodecode"]
    assert nc["enabled"] is True
    assert nc["api_key"] == "sk-nc-test"
    assert nc["model"] == "nodecode-cyber-v1"
    assert nc["base_url"] == "https://api.nodecode.ai/v1"
