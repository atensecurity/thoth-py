"""Local test helpers. Nothing here enforces policy.

These mock clients decide on the machine they run on: no call reaches Thoth, no decision is
recorded, and approvals are granted automatically. They exist so an example or a unit test can
run without a Thoth service. They are only ever used when your code imports this module and
calls it; no environment variable or configuration value selects them.

Do not use this module in a deployed agent.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
import uuid

from thoth._context import _CURRENT_SESSION
from thoth.integrations.langgraph import _coerce_task_context, _instrument_with_runtime, _LangGraphRuntime
from thoth.models import BehavioralEvent, DecisionType, EnforcementDecision, EnforcementMode, ThothConfig
from thoth.session import SessionContext

logger = logging.getLogger(__name__)


def _should_step_up_for_phi(tool_name: str, data_classification: str | None) -> bool:
    if str(data_classification or "").strip().upper() != "PHI":
        return False
    lowered = tool_name.lower()
    return any(token in lowered for token in ("write", "delete", "modify", "export"))


class MockEnforcerClient:
    """Decides locally from the approved scope. Sends nothing to Thoth and records nothing."""

    def __init__(self, config: ThothConfig, hold_decisions: dict[str, EnforcementDecision]) -> None:
        self._config = config
        self._hold_decisions = hold_decisions

    def _decision(self, tool_name: str, session_id: str) -> EnforcementDecision:
        in_scope = tool_name in self._config.approved_scope
        trace_id = self._config.enforcement_trace_id or session_id
        violation_id = f"vio_mock_{uuid.uuid4().hex[:12]}"

        if _should_step_up_for_phi(tool_name, self._config.data_classification):
            hold_token = f"tok_phi_{uuid.uuid4().hex[:12]}"
            allow = EnforcementDecision(
                decision=DecisionType.ALLOW,
                reason="mock step-up approved",
                authorization_decision="ALLOW",
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_step_up_approved",
                latency_ms=2000.0,
            )
            self._hold_decisions[hold_token] = allow
            return EnforcementDecision(
                decision=DecisionType.STEP_UP,
                reason="mock PHI minimum-necessary step-up",
                authorization_decision="STEP_UP",
                hold_token=hold_token,
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_phi_step_up",
                latency_ms=5.0,
            )

        if in_scope:
            return EnforcementDecision(
                decision=DecisionType.ALLOW,
                reason="mock allow: in approved scope",
                authorization_decision="ALLOW",
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_scope_allow",
                latency_ms=5.0,
            )

        mode = self._config.enforcement
        if mode == EnforcementMode.OBSERVE:
            return EnforcementDecision(
                decision=DecisionType.ALLOW,
                reason="mock observe allow: out of scope",
                authorization_decision="ALLOW",
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_observe_allow",
                latency_ms=5.0,
            )

        if mode in {EnforcementMode.STEP_UP, EnforcementMode.PROGRESSIVE}:
            hold_token = f"tok_step_up_{uuid.uuid4().hex[:12]}"
            allow = EnforcementDecision(
                decision=DecisionType.ALLOW,
                reason="mock step-up approved",
                authorization_decision="ALLOW",
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_step_up_approved",
                latency_ms=2000.0,
            )
            self._hold_decisions[hold_token] = allow
            return EnforcementDecision(
                decision=DecisionType.STEP_UP,
                reason="mock out-of-scope step-up",
                authorization_decision="STEP_UP",
                hold_token=hold_token,
                enforcement_trace_id=trace_id,
                decision_reason_code="mock_scope_step_up",
                latency_ms=5.0,
            )

        return EnforcementDecision(
            decision=DecisionType.BLOCK,
            reason="mock block: tool not in approved scope",
            authorization_decision="BLOCK",
            violation_id=violation_id,
            enforcement_trace_id=trace_id,
            decision_reason_code="mock_scope_block",
            latency_ms=5.0,
        )

    def check(
        self,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> EnforcementDecision:
        del tool_calls, tool_args, action_attestation_id
        return self._decision(tool_name, session_id)

    async def acheck(
        self,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> EnforcementDecision:
        del tool_calls, tool_args, action_attestation_id
        return self._decision(tool_name, session_id)


class MockStepUpClient:
    """Approves every held action after a short pause. No reviewer is asked."""

    def __init__(self, hold_decisions: dict[str, EnforcementDecision]) -> None:
        self._hold_decisions = hold_decisions

    def wait(self, hold_token: str) -> EnforcementDecision:
        time.sleep(2.0)
        return self._hold_decisions.get(
            hold_token,
            EnforcementDecision(decision=DecisionType.BLOCK, reason="mock step-up token not found"),
        )

    async def await_decision(self, hold_token: str) -> EnforcementDecision:
        await asyncio.sleep(2.0)
        return self._hold_decisions.get(
            hold_token,
            EnforcementDecision(decision=DecisionType.BLOCK, reason="mock step-up token not found"),
        )


class NoopEmitter:
    """Drops every event."""

    def emit(self, event: BehavioralEvent) -> None:
        del event


def instrument_langgraph_with_mocks(
    graph_or_tools: Any,
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str = "local-test",
    user_id: str = "system",
    enforcement: str = "block",
    session_id: str | None = None,
    session_intent: str | None = None,
    enforcement_trace_id: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: str | dict[str, Any] | None = None,
) -> Any:
    """Instrument LangGraph tools or graphs with local mock clients, for tests and examples only.

    Takes the same input as ``thoth.instrument_langgraph`` and returns the same type, but nothing
    is sent to Thoth: decisions come from ``approved_scope``, approvals are automatic and no
    event is recorded. A warning is logged on every call.
    """
    logger.warning(
        "thoth: local mock clients in use for agent=%s; no call is sent to Thoth, nothing is recorded and policy is NOT enforced",
        agent_id,
    )
    config = ThothConfig(
        agent_id=agent_id,
        approved_scope=approved_scope,
        tenant_id=tenant_id,
        user_id=user_id,
        enforcement=EnforcementMode(enforcement),
        session_intent=session_intent,
        purpose=purpose,
        data_classification=data_classification,
        task_context=_coerce_task_context(task_context),
        enforcement_trace_id=enforcement_trace_id,
    )
    session = SessionContext(config, session_id=session_id)
    _CURRENT_SESSION.set(session)
    hold_decisions: dict[str, EnforcementDecision] = {}
    runtime = _LangGraphRuntime(
        config=config,
        session=session,
        emitter=NoopEmitter(),
        enforcer=MockEnforcerClient(config, hold_decisions),
        step_up=MockStepUpClient(hold_decisions),
    )
    return _instrument_with_runtime(graph_or_tools, runtime)


__all__ = [
    "MockEnforcerClient",
    "MockStepUpClient",
    "NoopEmitter",
    "instrument_langgraph_with_mocks",
]
