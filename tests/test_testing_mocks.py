# tests/test_testing_mocks.py
"""Mock clients are an explicit test helper (thoth.testing). The environment never selects them."""

from __future__ import annotations

import logging

import pytest

from thoth.emitter import HttpEmitter
from thoth.enforcer_client import EnforcerClient
from thoth.exceptions import ThothPolicyViolation
from thoth.integrations import langgraph as langgraph_integration
from thoth.step_up import StepUpClient
from thoth.testing import MockEnforcerClient, MockStepUpClient, NoopEmitter, instrument_langgraph_with_mocks


def _build_runtime():
    return langgraph_integration._build_runtime(
        agent_id="agent",
        approved_scope=["lookup"],
        tenant_id="trantor",
        user_id="system",
        enforcement="block",
        api_key="key",
        api_url="https://enforce.example.com",
        session_id=None,
        session_intent=None,
        environment="prod",
        enforcement_trace_id=None,
        purpose=None,
        data_classification=None,
        task_context=None,
        fail_open=False,
        event_ingest_token=None,
    )


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", "TRUE"])
def test_mock_mode_variable_does_not_change_the_clients(value, monkeypatch, caplog) -> None:
    monkeypatch.setenv("THOTH_MOCK_MODE", value)
    monkeypatch.setattr(langgraph_integration, "_mock_mode_warned", False)

    with caplog.at_level(logging.WARNING, logger="thoth"):
        runtime = _build_runtime()
        _build_runtime()

    assert type(runtime._enforcer) is EnforcerClient
    assert type(runtime._step_up) is StepUpClient
    assert type(runtime._emitter) is HttpEmitter
    warnings = [record for record in caplog.records if "THOTH_MOCK_MODE" in record.getMessage()]
    assert len(warnings) == 1
    assert "no longer honoured" in warnings[0].getMessage()
    assert "enforcement is live" in warnings[0].getMessage()


def test_no_mock_mode_warning_when_the_variable_is_unset(monkeypatch, caplog) -> None:
    monkeypatch.delenv("THOTH_MOCK_MODE", raising=False)
    monkeypatch.setattr(langgraph_integration, "_mock_mode_warned", False)

    with caplog.at_level(logging.WARNING, logger="thoth"):
        runtime = _build_runtime()

    assert type(runtime._enforcer) is EnforcerClient
    assert "THOTH_MOCK_MODE" not in caplog.text


def test_the_integration_module_holds_no_mock_clients() -> None:
    names = [name for name in vars(langgraph_integration) if "mock" in name.lower() or "noop" in name.lower()]
    assert names == ["_mock_mode_warned", "_warn_mock_mode_env_ignored"]


def test_the_explicit_helper_decides_locally_and_says_so(caplog) -> None:
    calls: list[str] = []

    def lookup(query: str) -> str:
        calls.append(query)
        return f"lookup:{query}"

    def delete_record(record_id: str) -> str:
        calls.append(record_id)
        return "deleted"

    with caplog.at_level(logging.WARNING, logger="thoth"):
        governed_lookup, governed_delete = instrument_langgraph_with_mocks(
            [lookup, delete_record],
            agent_id="agent",
            approved_scope=["lookup"],
        )

    assert "policy is NOT enforced" in caplog.text
    assert governed_lookup("a") == "lookup:a"
    with pytest.raises(ThothPolicyViolation):
        governed_delete("r1")
    assert calls == ["a"]


def test_the_mock_classes_are_only_in_the_testing_module() -> None:
    for cls in (MockEnforcerClient, MockStepUpClient, NoopEmitter):
        assert cls.__module__ == "thoth.testing"
