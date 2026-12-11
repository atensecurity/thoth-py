"""Observe mode records a request the SDK cannot build as a flagged, argument-free request."""

from __future__ import annotations

import datetime
import json
import logging
from typing import Any

import httpx
import pytest

import thoth
from thoth import enforcer_client, usage
from thoth.enforcer_client import MAX_REQUEST_BYTES, EnforcerClient
from thoth.models import EnforcementMode, ThothConfig

CANARY = "CANARY-SECRET-VALUE-9f3"
BASE = "https://enforce.example.com"


@pytest.fixture(autouse=True)
def _fresh_capability_cache():
    enforcer_client._reset_capability_cache()
    yield
    enforcer_client._reset_capability_cache()


def _config(mode: EnforcementMode = EnforcementMode.OBSERVE, **extra: Any) -> ThothConfig:
    return ThothConfig(
        agent_id="test-agent",
        approved_scope=["read:data"],
        tenant_id="acme",
        api_url=BASE,
        enforcement=mode,
        **extra,
    )


class _Enforcer:
    """A mock enforcer that records every request it receives."""

    def __init__(self, *, health=None, health_status=200, post_status=200, post_exc=None, health_exc=None, serves_v1=False) -> None:
        # By default this is an older enforcer: /v1/capabilities answers 404 and only /health has the answer.
        self.serves_v1 = serves_v1
        self.health = {"status": "ok", "capabilities": {"client_request_error": True}} if health is None else health
        self.health_status = health_status
        self.post_status = post_status
        self.post_exc = post_exc
        self.health_exc = health_exc
        self.gets: list[httpx.Request] = []
        self.posts: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            self.gets.append(request)
            if request.url.path == "/v1/capabilities" and not self.serves_v1:
                return httpx.Response(404, json={"detail": "Not Found"})
            if self.health_exc is not None:
                raise self.health_exc
            return httpx.Response(self.health_status, json=self.health)
        self.posts.append(request)
        if self.post_exc is not None:
            raise self.post_exc
        return httpx.Response(self.post_status, json={"decision": "ALLOW", "reason": "observe_mode"})

    @property
    def health_gets(self) -> list[httpx.Request]:
        return [r for r in self.gets if r.url.path == "/health"]

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.posts]


def _client(enforcer: _Enforcer, config: ThothConfig | None = None) -> EnforcerClient:
    transport = httpx.MockTransport(enforcer.handler)
    return EnforcerClient(
        config or _config(),
        http=httpx.Client(transport=transport, base_url=BASE),
        async_http=httpx.AsyncClient(transport=transport, base_url=BASE),
    )


def _drain_usage() -> None:
    while usage.take_pending_usage() is not None:
        pass


def _cycle() -> dict:
    d: dict = {"canary": CANARY}
    d["self"] = d
    return d


def _deep(depth: int) -> dict:
    node: dict = {"leaf": CANARY}
    for _ in range(depth):
        node = {"n": [node]}
    return node


NAN = {"x": float("nan"), "c": CANARY}

CASES = {
    "nan": (NAN, "non_finite_number"),
    "infinity": ({"x": float("inf"), "c": CANARY}, "non_finite_number"),
    "neg_infinity_nested": ({"a": [{"x": -float("inf")}], "c": CANARY}, "non_finite_number"),
    "datetime": ({"x": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC), "c": CANARY}, "unserialisable_value"),
    "bytes": ({"x": b"abc", "c": CANARY}, "unserialisable_value"),
    "set": ({"x": {1, 2}, "c": CANARY}, "unserialisable_value"),
    "cycle": (_cycle(), "unserialisable_value"),
    "too_deep": (_deep(5000), "too_deep"),
    "too_large": ({"blob": "x" * (MAX_REQUEST_BYTES + 10), "c": CANARY}, "too_large"),
}


def _assert_flagged(body: dict, expected: str) -> None:
    assert body["client_request_error"] == expected
    assert "tool_args" not in body
    assert "client_findings" not in body
    assert not any(k.startswith("conversation") for k in body)
    assert body["agent_id"] == "test-agent"
    assert body["tool_name"] == "read:data"
    assert body["session_id"] == "sess-1"
    assert body["enforcement_trace_id"]
    assert body["action_attestation_id"]
    assert body["enforcement_mode"] == "observe"
    assert CANARY not in json.dumps(body)


@pytest.mark.parametrize("name", list(CASES))
def test_observe_sends_one_flagged_request_sync(name, caplog) -> None:
    args, expected = CASES[name]
    enforcer = _Enforcer()
    client = _client(enforcer)

    with caplog.at_level(logging.DEBUG, logger="thoth"):
        decision = client.check("read:data", session_id="sess-1", tool_calls=[], tool_args=args)

    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities", "/health"]
    assert [r.url.path for r in enforcer.posts] == ["/v1/enforce"]
    _assert_flagged(enforcer.bodies()[0], expected)
    # The local answer blocks: the SDK applies it whatever the client's mode label says.
    assert decision.is_block
    assert CANARY not in caplog.text


@pytest.mark.parametrize("name", list(CASES))
async def test_observe_sends_one_flagged_request_async(name, caplog) -> None:
    args, expected = CASES[name]
    enforcer = _Enforcer()
    client = _client(enforcer)

    with caplog.at_level(logging.DEBUG, logger="thoth"):
        decision = await client.acheck("read:data", session_id="sess-1", tool_calls=[], tool_args=args)

    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities", "/health"]
    assert len(enforcer.posts) == 1
    _assert_flagged(enforcer.bodies()[0], expected)
    assert decision.is_block
    assert CANARY not in caplog.text


def test_flagged_request_has_unique_attestation_and_stable_trace() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer)
    for _ in range(2):
        client.check("read:data", session_id="sess-1", tool_calls=[], tool_args=NAN)
    first, second = enforcer.bodies()
    assert first["action_attestation_id"] != second["action_attestation_id"]
    assert first["enforcement_trace_id"] == second["enforcement_trace_id"] == "sess-1"


def test_caller_attestation_id_is_used() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer)
    client.check("read:data", session_id="sess-1", tool_calls=[], tool_args=NAN, action_attestation_id="att-1")
    assert enforcer.bodies()[0]["action_attestation_id"] == "att-1"


def test_no_scan_findings_on_flagged_request_when_data_handling_is_on(monkeypatch) -> None:
    scanned: list[dict] = []

    class _Scanner:
        def client_findings(self, tool_name, tool_args, metadata):
            scanned.append(tool_args)
            return {"scanner": "fake"}

    monkeypatch.setattr(enforcer_client, "load_scanner", _Scanner)
    enforcer = _Enforcer()
    client = _client(enforcer, _config(data_handling_tool_arguments="redact"))
    assert client._data_handling is not None
    # Redaction transforms most unbuildable values into a buildable request, so the flagged
    # payload is checked directly: even if arguments are passed, neither they nor a scan of them is sent.
    body = client._payload(
        "read:data", "sess-1", [], tool_args={"c": CANARY}, usage={"prompt_tokens": 1}, client_request_error="too_large"
    )
    assert scanned == []
    assert body["client_request_error"] == "too_large"
    assert "tool_args" not in body
    assert "client_findings" not in body
    assert "prompt_tokens" not in body
    assert CANARY not in json.dumps(body)
    assert "client_findings" not in body
    assert "tool_args" not in body
    assert CANARY not in json.dumps(body)


def test_usage_is_restored_and_not_sent_on_flagged_request() -> None:
    _drain_usage()
    thoth.report_usage(4, 1)
    enforcer = _Enforcer()
    client = _client(enforcer)

    client.check("read:data", session_id="sess-1", tool_calls=[], tool_args=NAN)

    body = enforcer.bodies()[0]
    assert "prompt_tokens" not in body
    assert "completion_tokens" not in body
    assert usage.take_pending_usage() == {"prompt_tokens": 4, "completion_tokens": 1}


def test_capability_is_read_once_and_cached_across_clients_and_calls() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer)
    other = _client(enforcer)
    for c in (client, client, other):
        c.check("read:data", session_id="sess-1", tool_calls=[], tool_args=NAN)
    assert len(enforcer.health_gets) == 1
    assert len(enforcer.posts) == 3


def test_capability_cache_expires_after_ten_minutes(monkeypatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(enforcer_client.time, "monotonic", lambda: now[0])
    enforcer = _Enforcer()
    client = _client(enforcer)
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    now[0] += 9 * 60
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(enforcer.health_gets) == 1
    now[0] += 2 * 60
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(enforcer.health_gets) == 2


def test_healthy_calls_never_read_health() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer)
    client.check("read:data", session_id="s", tool_calls=[], tool_args={"x": 1})
    assert enforcer.gets == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"health": {"status": "ok"}},
        {"health": {"capabilities": {}}},
        {"health": {"capabilities": {"client_request_error": False}}},
        {"health": {"capabilities": {"client_request_error": "yes"}}},
        {"health": {"capabilities": []}},
        {"health": ["not", "an", "object"]},
        {"health_status": 500},
        {"health_status": 404},
        {"health_exc": httpx.ConnectError("refused")},
    ],
)
def test_unsupported_enforcer_sends_nothing_and_behaves_as_today(kwargs, caplog) -> None:
    _drain_usage()
    thoth.report_usage(4, 1)
    enforcer = _Enforcer(**kwargs)
    client = _client(enforcer)

    with caplog.at_level(logging.WARNING, logger="thoth"):
        d1 = client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
        d2 = client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)

    assert enforcer.posts == []
    assert d1.is_block
    assert d2.is_block
    assert "request could not be built" in (d1.reason or "")
    assert usage.take_pending_usage() == {"prompt_tokens": 4, "completion_tokens": 1}
    # The unsupported answer is cached, and logged once.
    assert len(enforcer.health_gets) == 1
    assert sum("client_request_error" in r.getMessage() for r in caplog.records) == 1
    assert CANARY not in caplog.text


async def test_unsupported_enforcer_async() -> None:
    enforcer = _Enforcer(health={"status": "ok"})
    client = _client(enforcer)
    decision = await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert enforcer.posts == []
    assert decision.is_block


@pytest.mark.parametrize("mode", [EnforcementMode.BLOCK, EnforcementMode.STEP_UP, EnforcementMode.PROGRESSIVE])
def test_enforce_modes_send_nothing(mode) -> None:
    enforcer = _Enforcer()
    client = _client(enforcer, _config(mode))
    for args in (CASES["nan"][0], CASES["too_large"][0], CASES["too_deep"][0]):
        decision = client.check("read:data", session_id="s", tool_calls=[], tool_args=args)
        assert decision.is_block
    assert enforcer.gets == []
    assert enforcer.posts == []


async def test_enforce_mode_sends_nothing_async() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer, _config(EnforcementMode.BLOCK))
    decision = await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert decision.is_block
    assert enforcer.gets == []
    assert enforcer.posts == []


def test_culprit_outside_the_arguments_sends_nothing() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer, _config(task_context={"x": float("nan")}))
    decision = client.check("read:data", session_id="s", tool_calls=[], tool_args={"ok": 1})
    assert decision.is_block
    assert enforcer.posts == []


def test_flagged_request_failure_is_swallowed_and_not_retried() -> None:
    for kwargs in ({"post_status": 422}, {"post_status": 503}, {"post_exc": httpx.ReadTimeout("slow")}):
        enforcer_client._reset_capability_cache()
        enforcer = _Enforcer(**kwargs)
        client = _client(enforcer)
        decision = client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
        assert decision.is_block
        assert len(enforcer.posts) == 1


async def test_flagged_request_failure_is_swallowed_async() -> None:
    enforcer = _Enforcer(post_exc=httpx.ConnectError("down"))
    client = _client(enforcer)
    decision = await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert decision.is_block
    assert len(enforcer.posts) == 1


def test_flagged_request_uses_a_short_timeout() -> None:
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(dict(request.extensions.get("timeout", {})))
        return httpx.Response(200, json={"capabilities": {"client_request_error": True}})

    transport = httpx.MockTransport(handler)
    client = EnforcerClient(
        _config(),
        http=httpx.Client(transport=transport, base_url=BASE),
        async_http=httpx.AsyncClient(transport=transport, base_url=BASE),
    )
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(seen) == 2
    for timeouts in seen:
        assert max(v for v in timeouts.values() if v is not None) <= 2.0


_IDENTIFIERS = (
    "agent_id",
    "tenant_id",
    "user_id",
    "tool_name",
    "session_id",
    "session_tool_calls",
    "approved_scope",
    "environment",
    "enforcement_mode",
    "identity_binding",
    "enforcement_trace_id",
    "action_attestation_id",
    "client_request_error",
)


def _context_config(**handling: Any) -> ThothConfig:
    return _config(
        task_context={"note": CANARY},
        request_metadata={"m": CANARY},
        purpose=CANARY,
        session_intent=CANARY,
        data_classification="internal",
        model_name=CANARY,
        auth_context={"a": CANARY},
        **handling,
    )


@pytest.mark.parametrize(
    ("handling", "context_allowed"),
    [
        ({"data_handling_prompts": "hash"}, False),
        ({"data_handling_tool_arguments": "redact"}, False),
        ({"data_handling_prompts": "drop", "data_handling_tool_arguments": "hash"}, False),
        ({}, True),
    ],
)
def test_flagged_request_is_identifiers_only_when_data_handling_is_configured(handling, context_allowed) -> None:
    # Tool-argument handling can make most unbuildable values buildable, so build the flagged
    # payload directly; the prompts-only case is also checked end to end below.
    client = _client(_Enforcer(), _context_config(**handling))
    body = client._payload("read:data", "sess-1", ["a"], tool_args={"c": CANARY}, client_request_error="too_large")
    for key in _IDENTIFIERS:
        assert key in body, key
    assert body["data_classification"] == "internal"
    for key in ("tool_args", "client_findings", "data_handling"):
        assert key not in body
    assert (CANARY in json.dumps(body)) is context_allowed
    if not context_allowed:
        for key in ("task_context", "metadata", "session_intent", "purpose", "model_name", "auth_context"):
            assert key not in body


@pytest.mark.parametrize(
    ("handling", "kept"),
    [
        ({"data_handling_prompts": "hash"}, False),
        ({"data_handling_tool_arguments": "redact"}, False),
        ({}, True),
    ],
)
def test_config_identity_binding_entries_only_sent_without_data_handling(handling, kept) -> None:
    client = _client(_Enforcer(), _config(identity_binding={"custom": CANARY}, **handling))
    body = client._payload("read:data", "sess-1", [], client_request_error="too_large")
    assert (CANARY in json.dumps(body["identity_binding"])) is kept
    if not kept:
        assert set(body["identity_binding"]) == {"agent_id", "tenant_id", "user_id"}
    assert "custom" in body["identity_binding"] if kept else True


def test_id_only_identity_binding_omits_an_unset_user_id() -> None:
    # user_id defaults to "system"; an empty or None value is "unset".
    for unset in ("", None):
        config = _config(data_handling_prompts="hash")
        object.__setattr__(config, "user_id", unset)
        client = _client(_Enforcer(), config)
        body = client._payload("read:data", "sess-1", [], client_request_error="too_large")
        assert body["identity_binding"] == {"agent_id": "test-agent", "tenant_id": "acme"}
    client = _client(_Enforcer(), _config(data_handling_prompts="hash", user_id="u-1"))
    body = client._payload("read:data", "sess-1", [], client_request_error="too_large")
    assert body["identity_binding"]["user_id"] == "u-1"


def test_health_is_read_without_credentials_and_without_following_redirects() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(302, headers={"location": "https://elsewhere.example.com/health"})
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    headers = {"x-api-key": "k-secret", "Authorization": "Bearer k-secret"}
    client = EnforcerClient(
        _config(),
        http=httpx.Client(transport=transport, base_url=BASE, headers=headers),
        async_http=httpx.AsyncClient(transport=transport, base_url=BASE, headers=headers),
    )
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    gets = [r for r in seen if r.method == "GET"]
    assert [r.url.path for r in gets] == ["/v1/capabilities", "/health"]
    for get in gets:
        assert "x-api-key" not in get.headers
        assert "authorization" not in get.headers
    # A redirect is not followed on either path, and means unsupported.
    assert [r.method for r in seen] == ["GET", "GET"]


async def test_health_is_read_without_credentials_async() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"capabilities": {"client_request_error": True}})

    transport = httpx.MockTransport(handler)
    headers = {"x-api-key": "k-secret", "Authorization": "Bearer k-secret"}
    client = EnforcerClient(
        _config(),
        http=httpx.Client(transport=transport, base_url=BASE, headers=headers),
        async_http=httpx.AsyncClient(transport=transport, base_url=BASE, headers=headers),
    )
    await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    gets = [r for r in seen if r.method == "GET"]
    assert gets
    assert all("x-api-key" not in g.headers and "authorization" not in g.headers for g in gets)
    # The enforce request itself still carries the key.
    assert next(r for r in seen if r.method == "POST").headers["x-api-key"] == "k-secret"


def test_oversized_or_malformed_health_body_is_unsupported() -> None:
    padding = " " * (64 * 1024 + 10)
    big = b'{"capabilities":{"client_request_error":true}}' + padding.encode()
    for content in (big, b"not json", b'["x"]'):
        enforcer_client._reset_capability_cache()
        seen: list[str] = []

        def handler(request: httpx.Request, content: bytes = content, seen: list[str] = seen) -> httpx.Response:
            seen.append(request.method)
            return httpx.Response(200, content=content)

        transport = httpx.MockTransport(handler)
        client = EnforcerClient(
            _config(),
            http=httpx.Client(transport=transport, base_url=BASE),
            async_http=httpx.AsyncClient(transport=transport, base_url=BASE),
        )
        client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
        assert seen == ["GET", "GET"]


def test_health_failures_are_cached_for_a_minute_and_clean_answers_for_ten(monkeypatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(enforcer_client.time, "monotonic", lambda: now[0])
    failing = _Enforcer(health_status=503)
    client = _client(failing)
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    now[0] += 50
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(failing.health_gets) == 1
    now[0] += 20
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(failing.health_gets) == 2

    enforcer_client._reset_capability_cache()
    clean = _Enforcer(health={"status": "ok"})
    client = _client(clean)
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    now[0] += 120
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(clean.health_gets) == 1
    now[0] += 500
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert len(clean.health_gets) == 2


def test_prompts_only_data_handling_sends_identifiers_only_end_to_end() -> None:
    enforcer = _Enforcer()
    client = _client(enforcer, _context_config(data_handling_prompts="hash"))
    client.check("read:data", session_id="sess-1", tool_calls=[], tool_args=NAN)
    body = enforcer.bodies()[0]
    assert body["client_request_error"] == "non_finite_number"
    assert CANARY not in json.dumps(body)
    assert "data_handling" not in body


def test_failure_logs_do_not_echo_values(caplog) -> None:
    enforcer = _Enforcer(health_exc=httpx.ConnectError(f"refused {CANARY}"))
    client = _client(enforcer)
    with caplog.at_level(logging.DEBUG, logger="thoth"):
        client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert CANARY not in caplog.text


def test_the_v1_capabilities_path_is_read_first_and_is_enough() -> None:
    enforcer = _Enforcer(serves_v1=True)
    client = _client(enforcer)
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities"]
    assert len(enforcer.posts) == 1
    assert enforcer.bodies()[0]["client_request_error"] == "non_finite_number"


def test_an_older_enforcer_is_read_on_health_after_a_404_on_the_v1_path() -> None:
    enforcer = _Enforcer(serves_v1=False)
    client = _client(enforcer)
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities", "/health"]
    assert len(enforcer.posts) == 1


def test_a_v1_path_that_says_unsupported_falls_back_to_health() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            seen.append(request.url.path)
            supported = request.url.path == "/health"
            return httpx.Response(200, json={"capabilities": {"client_request_error": supported}})
        seen.append("POST")
        return httpx.Response(200, json={"decision": "ALLOW", "reason": "observe_mode"})

    transport = httpx.MockTransport(handler)
    client = EnforcerClient(
        _config(),
        http=httpx.Client(transport=transport, base_url=BASE),
        async_http=httpx.AsyncClient(transport=transport, base_url=BASE),
    )
    client.check("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert seen == ["/v1/capabilities", "/health", "POST"]


async def test_the_async_probe_reads_the_v1_path_first() -> None:
    enforcer = _Enforcer(serves_v1=True)
    client = _client(enforcer)
    await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities"]
    assert len(enforcer.posts) == 1


async def test_the_async_probe_falls_back_to_health() -> None:
    enforcer = _Enforcer(serves_v1=False)
    client = _client(enforcer)
    await client.acheck("read:data", session_id="s", tool_calls=[], tool_args=NAN)
    assert [r.url.path for r in enforcer.gets] == ["/v1/capabilities", "/health"]
    assert len(enforcer.posts) == 1

