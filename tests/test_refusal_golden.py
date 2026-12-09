# tests/test_refusal_golden.py
"""The shared refusal contract (testdata/sdk/refusal_golden.json): every SDK answers a billing refusal the same way.

The TypeScript and Go SDKs run the same cases against the same bytes; scripts/release/test_sdk_refusal_golden.py fails if
the four copies of the file drift apart.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from thoth.enforcer_client import EnforcerClient
from thoth.models import ThothConfig

_GOLDEN = json.loads((Path(__file__).parent / "fixtures" / "refusal_golden.json").read_text(encoding="utf-8"))["billing_refusal"]


class _StubHTTPClient:
    def __init__(self, response: httpx.Response) -> None:
        self._response = response

    def post(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return self._response


def _config(*, fail_open: bool) -> ThothConfig:
    return ThothConfig(
        agent_id="test-agent",
        approved_scope=["read:data"],
        tenant_id="trantor",
        api_url="https://enforce.example.com",
        fail_open=fail_open,
    )


@pytest.mark.parametrize("fail_open", [True, False])
@pytest.mark.parametrize("case", _GOLDEN["cases"], ids=[case["name"] for case in _GOLDEN["cases"]])
def test_the_refusal_answer_matches_the_shared_contract(case: dict, fail_open: bool) -> None:
    request = httpx.Request("POST", "https://enforce.example.com/v1/enforce")
    response = httpx.Response(case["status"], request=request, content=case["body"].encode("utf-8"))
    client = EnforcerClient(_config(fail_open=fail_open))
    client._http = _StubHTTPClient(response)  # type: ignore[assignment]

    decision = client.check("read:data", session_id="sess-1", tool_calls=[])

    expect = case["expect"]
    assert decision.decision.value == expect["decision"]
    assert decision.reason == expect["reason"]
    assert (decision.decision_reason_code or None) == expect["decision_reason_code"]


def test_the_default_message_and_code_are_the_contract() -> None:
    from thoth import enforcer_client

    source = Path(enforcer_client.__file__).read_text(encoding="utf-8")
    assert _GOLDEN["default_message"] in source
    assert f'"{_GOLDEN["default_code"]}"' in source
