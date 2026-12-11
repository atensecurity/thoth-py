# thoth/enforcer_client.py
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import threading
import time
from typing import Any
import uuid

import httpx

from thoth.http_diagnostics import auth_failure_hint, extract_http_error_detail
from thoth.local_scan import load_scanner
from thoth.logging_config import configure_thoth_logging_from_env
from thoth.models import DecisionType, EnforcementDecision, EnforcementMode, HumanExplanation, ThothConfig
from thoth.usage import restore_pending_usage, take_pending_usage

logger = logging.getLogger(__name__)

_TIMEOUT = httpx.Timeout(connect=2.0, read=5.0, write=2.0, pool=2.0)
_FAIL_CLOSED_FALLBACK = EnforcementDecision(
    decision=DecisionType.BLOCK,
    reason="enforcer unavailable",
)
_FAIL_OPEN_FALLBACK = EnforcementDecision(
    decision=DecisionType.ALLOW,
    reason="enforcer unavailable (fail-open)",
)


# The enforcer's default request limit. A body over it is refused locally and never sent:
# the server answers 413 but may reset the connection while the client is still uploading,
# which would look like a transport failure, and fail-open treats that as allow.
MAX_REQUEST_BYTES = 4 * 1024 * 1024
REQUEST_NOT_BUILT_REASON = "request could not be built"
RESPONSE_NOT_UNDERSTOOD_REASON = "enforcer response not understood"
REQUEST_TOO_LARGE_REASON = (
    "enforcer_request_too_large: the request is larger than the enforcer accepts, so the action is not allowed; "
    "use smaller tool arguments or ask a reviewer for a held action"
)


# Observe mode: a request the SDK cannot build is still recorded by the enforcer, as a second,
# small request that carries a closed class name and no arguments. Only an enforcer that says
# so on GET /v1/capabilities (or, for an older or customer-hosted enforcer, GET /health) receives it;
# any other answer means "not supported" and nothing is sent.
CLIENT_REQUEST_ERROR_CAPABILITY = "client_request_error"
_CAPABILITY_TTL_SECONDS = 600.0  # a clean 2xx answer, supported or not
_CAPABILITY_FAILURE_TTL_SECONDS = 60.0  # an error, timeout, redirect, non-2xx or unreadable body
_HEALTH_BODY_LIMIT = 64 * 1024
_FLAGGED_TIMEOUT = httpx.Timeout(2.0)
_NODE_BUDGET = 100_000
# What a flagged request keeps when the client has any data handling configured.
_FLAGGED_IDENTIFIER_FIELDS = frozenset(
    {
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
        "data_classification",
    }
)
_capability_cache: dict[str, tuple[bool, float]] = {}
_capability_lock = threading.Lock()
_warned: set[str] = set()


def _reset_capability_cache() -> None:
    """Forget what enforcers reported and which warnings were logged (tests)."""
    with _capability_lock:
        _capability_cache.clear()
        _warned.clear()


def _warn_once(key: str, message: str, *args: Any) -> None:
    with _capability_lock:
        if key in _warned:
            return
        _warned.add(key)
    logger.warning(message, *args)


def _has_non_finite_number(value: Any) -> bool:
    """Walk arguments (iteratively, so depth cannot fail it) looking for NaN or an infinity."""
    stack: list[Any] = [value]
    seen: set[int] = set()
    visited = 0
    while stack:
        node = stack.pop()
        if isinstance(node, float):
            if not math.isfinite(node):
                return True
            continue
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list | tuple):
            children = node
        else:
            continue
        if id(node) in seen:
            continue
        seen.add(id(node))
        visited += len(node)
        if visited > _NODE_BUDGET:
            return False
        stack.extend(children)
    return False


def _classify_build_error(exc: BaseException, tool_args: dict[str, Any] | None) -> str:
    """Map a failed encode to the closed set the enforcer accepts, from the error type and a walk
    of the arguments, never from the error text (which can quote part of a value)."""
    if isinstance(exc, RecursionError):
        return "too_deep"
    if isinstance(exc, ValueError) and _has_non_finite_number(tool_args):
        return "non_finite_number"
    return "unserialisable_value"


_PROBE_FAILED = (False, False)
# The hosted proxy sends /v1/* to the enforcer but /health to another service, so the enforcer's
# capabilities are read from /v1/capabilities first; /health is the fallback for an enforcer without it.
_CAPABILITIES_PATH = "/v1/capabilities"
_HEALTH_PATH = "/health"


def _health_request(http: Any, path: str = _HEALTH_PATH) -> httpx.Request:
    """GET a capabilities path without credentials: both endpoints are unauthenticated, and a
    redirect must never carry the key."""
    request: httpx.Request = http.build_request("GET", path, timeout=_FLAGGED_TIMEOUT)
    for name in ("x-api-key", "authorization"):
        if name in request.headers:
            del request.headers[name]
    return request


def _health_status_ok(resp: httpx.Response) -> bool:
    if not resp.is_success:
        return False
    declared = resp.headers.get("content-length")
    return not (declared is not None and declared.isdigit() and int(declared) > _HEALTH_BODY_LIMIT)


def _capability_from_body(body: bytes) -> tuple[bool, bool]:
    """(supported, clean). A malformed body is not a clean answer."""
    try:
        parsed = json.loads(body)
    except Exception:
        return _PROBE_FAILED
    if not isinstance(parsed, dict):
        return _PROBE_FAILED
    capabilities = parsed.get("capabilities")
    return (isinstance(capabilities, dict) and capabilities.get(CLIENT_REQUEST_ERROR_CAPABILITY) is True, True)


def _probe_path(http: httpx.Client, path: str) -> tuple[bool, bool]:
    """Read one capabilities path once: (supported, clean). Only a clean 2xx answer is cached for long."""
    try:
        response = http.send(_health_request(http, path), stream=True, follow_redirects=False)
        try:
            if not _health_status_ok(response):
                return _PROBE_FAILED
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > _HEALTH_BODY_LIMIT:
                    return _PROBE_FAILED
            return _capability_from_body(body)
        finally:
            response.close()
    except Exception:
        return _PROBE_FAILED


def _probe_health(http: httpx.Client) -> tuple[bool, bool]:
    """(supported, clean): /v1/capabilities first, then /health unless the first said supported."""
    answer = _probe_path(http, _CAPABILITIES_PATH)
    if answer == (True, True):
        return answer
    return _probe_path(http, _HEALTH_PATH)


async def _aprobe_path(http: httpx.AsyncClient, path: str) -> tuple[bool, bool]:
    """Async twin of ``_probe_path``."""
    try:
        response = await http.send(_health_request(http, path), stream=True, follow_redirects=False)
        try:
            if not _health_status_ok(response):
                return _PROBE_FAILED
            body = b""
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > _HEALTH_BODY_LIMIT:
                    return _PROBE_FAILED
            return _capability_from_body(body)
        finally:
            await response.aclose()
    except Exception:
        return _PROBE_FAILED


async def _aprobe_health(http: httpx.AsyncClient) -> tuple[bool, bool]:
    """Async twin of ``_probe_health``."""
    answer = await _aprobe_path(http, _CAPABILITIES_PATH)
    if answer == (True, True):
        return answer
    return await _aprobe_path(http, _HEALTH_PATH)


def _cached_capability(key: str) -> bool | None:
    with _capability_lock:
        entry = _capability_cache.get(key)
    if entry is not None and entry[1] > time.monotonic():
        return entry[0]
    return None


def _store_capability(key: str, supported: bool, clean: bool = True) -> bool:
    ttl = _CAPABILITY_TTL_SECONDS if clean else _CAPABILITY_FAILURE_TTL_SECONDS
    with _capability_lock:
        _capability_cache[key] = (supported, time.monotonic() + ttl)
    if not supported:
        _warn_once(
            f"unsupported:{key}",
            "thoth: the enforcer does not report support for client_request_error; in observe mode a request that cannot be built is not recorded",
        )
    return supported


def _encode_request(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _blocked_with_reason(reason: str) -> EnforcementDecision:
    return EnforcementDecision(decision=DecisionType.BLOCK, reason=reason)


def _allowed_with_reason(reason: str) -> EnforcementDecision:
    return EnforcementDecision(decision=DecisionType.ALLOW, reason=reason)


def _parse_decision(resp: httpx.Response, tool_name: str) -> EnforcementDecision:
    """Read a 2xx enforce response. A body the SDK cannot read is a contract failure, not an outage.

    fail_open covers enforcer infrastructure failures only (network, timeouts, 5xx), so an unreadable
    success response blocks in both modes. The body is never logged: it can hold arbitrary content.
    """
    try:
        return EnforcementDecision.model_validate(resp.json())
    except Exception as exc:
        # The server answered 2xx, so it processed the call and counted its usage: no restore.
        logger.error(
            "thoth: enforcer response not understood (status=%s error=%s), blocking tool=%s",
            resp.status_code,
            type(exc).__name__,
            tool_name,
        )
        return _blocked_with_reason(RESPONSE_NOT_UNDERSTOOD_REASON)


def _unbuildable_request(exc: Exception, usage: dict[str, Any] | None, tool_name: str) -> EnforcementDecision:
    """The request could not be encoded (NaN, a datetime, bytes, a set): a caller bug, not an outage.

    Nothing was sent, so fail-open does not apply and the usage goes with the next call. Only the
    exception class is logged: the arguments can hold anything.
    """
    restore_pending_usage(usage)
    logger.error(
        "thoth: request could not be built (error=%s), blocking tool=%s",
        type(exc).__name__,
        tool_name,
    )
    return _blocked_with_reason(REQUEST_NOT_BUILT_REASON)


def _status_block_reason(status_code: int) -> str:
    """5xx is an outage and 429 a refusal to decide; neither is a rejection of the request."""
    if status_code == 429:
        return "enforcer rate limited (status=429)"
    if _is_outage_status(status_code):
        return f"enforcer unavailable (status={status_code})"
    return f"enforcer rejected request (status={status_code})"


def _is_retryable_status(status_code: int) -> bool:
    return status_code == 429 or status_code >= 500


def _is_outage_status(status_code: int) -> bool:
    """What fail-open covers. A 429 is not an outage: it blocks whatever the fail-open setting."""
    return status_code >= 500


def _warn_fail_open_env_ignored() -> None:
    if (os.getenv("THOTH_FAIL_OPEN") or "").strip():
        _warn_once(
            "fail-open-env",
            "thoth: THOTH_FAIL_OPEN is set but is no longer honoured; enforcer failures block unless fail-open is set in code (fail_open=True)",
        )


def _warn_client_enforcement_ignored(config: ThothConfig) -> None:
    if config.enforcement != EnforcementMode.BLOCK:
        _warn_once(
            "client-enforcement",
            "thoth: enforcement=%s is set in code but no longer changes enforcement; whether an agent observes or "
            "enforces is set in Thoth for the agent, and the SDK applies Thoth's decision",
            config.enforcement.value,
        )


_billing_logged: set[str] = set()


def _billing_decision(response: httpx.Response) -> EnforcementDecision | None:
    """A 402 billing_error blocks with Thoth's message, whatever the fail-open
    setting: fail-open covers outages, not an unpaid or exhausted workspace."""
    if response.status_code != 402:
        return None
    try:
        error = response.json().get("error") or {}
    except ValueError:
        error = {}
    if not isinstance(error, dict) or error.get("type") != "billing_error":
        return None
    message = str(error.get("message") or "Thoth billing requires attention before governed actions can continue.")
    code = str(error.get("code") or "billing_error")
    if code not in _billing_logged:
        # Once per process and reason, not once per tool call.
        _billing_logged.add(code)
        logger.error("thoth: %s", message)
    return EnforcementDecision(decision=DecisionType.BLOCK, reason=message, decision_reason_code=f"billing_{code}")


def enforcer_http_clients(config: ThothConfig) -> tuple[httpx.Client, httpx.AsyncClient]:
    # Both headers: some customer ingress stacks strip or rewrite Authorization
    # while keeping X-Api-Key, and the enforcer accepts either.
    headers = {"x-api-key": config.api_key, "Authorization": f"Bearer {config.api_key}"} if config.api_key else {}
    # resolved_enforcer_url follows the single-URL contract and mirrors resolved_api_url.
    enforcer_url = config.resolved_enforcer_url
    return (
        httpx.Client(base_url=enforcer_url, headers=headers, timeout=_TIMEOUT),
        httpx.AsyncClient(base_url=enforcer_url, headers=headers, timeout=_TIMEOUT),
    )


class EnforcerClient:
    def __init__(
        self,
        config: ThothConfig,
        *,
        http: httpx.Client | None = None,
        async_http: httpx.AsyncClient | None = None,
    ) -> None:
        """http and async_http share one connection pool across the clients of
        thoth.init(), one per user and session; they must already carry the
        key and enforcer URL (see enforcer_http_clients)."""
        configure_thoth_logging_from_env()
        _warn_fail_open_env_ignored()
        _warn_client_enforcement_ignored(config)
        self._config = config
        # Resolved once: the handler is immutable, so concurrent calls share it.
        self._data_handling = config.data_handling
        if http is None or async_http is None:
            http, async_http = enforcer_http_clients(config)
        self._http = http
        self._async_http = async_http

    def _payload(
        self,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
        usage: dict[str, Any] | None = None,
        client_request_error: str | None = None,
    ) -> dict[str, Any]:
        trace_id = self._config.enforcement_trace_id or session_id
        attestation_id = action_attestation_id or self._config.action_attestation_id or str(uuid.uuid4())
        identity_binding: dict[str, Any] = {
            "agent_id": self._config.agent_id,
            "tenant_id": self._config.tenant_id,
            "user_id": self._config.user_id,
        }
        identity_binding.update(dict(self._config.identity_binding or {}))
        auth_context = dict(self._config.auth_context or {})
        metadata = dict(self._config.request_metadata or {})
        runtime_identity = (self._config.mcp_runtime_identity or "").strip()
        if runtime_identity:
            metadata.setdefault("mcp_runtime_identity", runtime_identity)
            auth_context.setdefault("service_identity", runtime_identity)

        payload: dict[str, Any] = {
            "agent_id": self._config.agent_id,
            "tenant_id": self._config.tenant_id,
            "user_id": self._config.user_id,
            "identity_binding": identity_binding,
            "tool_name": tool_name,
            "session_id": session_id,
            "session_tool_calls": tool_calls,
            "approved_scope": self._config.approved_scope,
            "enforcement_mode": self._config.enforcement.value,
            "environment": self._config.environment,
            "enforcement_trace_id": trace_id,
            "action_attestation_id": attestation_id,
        }
        if metadata:
            payload["metadata"] = metadata
        if client_request_error is not None:
            # A flagged request never carries arguments, a scan of them or usage.
            payload["client_request_error"] = client_request_error
            tool_args = None
            usage = None
        if tool_args is not None:
            payload["tool_args"] = tool_args
        if usage:
            # Model usage reported with thoth.report_usage(), sent once (usage.py).
            payload.update(usage)
        if self._config.session_intent is not None:
            payload["session_intent"] = self._config.session_intent
        if self._config.purpose is not None:
            payload["purpose"] = self._config.purpose
        if self._config.data_classification is not None:
            payload["data_classification"] = self._config.data_classification
        if self._config.task_context:
            payload["task_context"] = self._config.task_context
        if self._config.model_name is not None:
            payload["model_name"] = self._config.model_name
        if self._config.model_provider is not None:
            payload["model_provider"] = self._config.model_provider
        if self._config.model_artifact_id is not None:
            payload["model_artifact_id"] = self._config.model_artifact_id
        if self._config.model_artifact_version is not None:
            payload["model_artifact_version"] = self._config.model_artifact_version
        if auth_context:
            payload["auth_context"] = auth_context
        if self._config.delegation_context:
            payload["delegation_context"] = dict(self._config.delegation_context)
        if (
            client_request_error is None
            and self._data_handling is not None
            and self._data_handling.tool_arguments is not None
            and self._config.data_handling_local_scan is not False
        ):
            # Scan the raw arguments before they are withheld. Only counts, categories,
            # hostnames and recipient domains are reported; a check that cannot finish is
            # left out so Thoth sees it as missing rather than clean.
            scanner = load_scanner()
            findings = scanner.client_findings(tool_name, tool_args if tool_args is not None else {}, metadata or None) if scanner is not None else None
            if findings is not None:
                payload["client_findings"] = findings
        if client_request_error is not None and self._data_handling is not None:
            # This request skips the data-handling transform, so it must not carry free text the
            # workspace withholds: identifiers only (data_classification is a label, kept).
            flagged = {k: v for k, v in payload.items() if k in _FLAGGED_IDENTIFIER_FIELDS}
            # identity_binding can hold arbitrary configured keys: send only the default ids.
            ids = {
                "agent_id": self._config.agent_id,
                "tenant_id": self._config.tenant_id,
                "user_id": self._config.user_id,
            }
            flagged["identity_binding"] = {k: v for k, v in ids.items() if v}
            return flagged
        if self._data_handling is not None:
            # Last, so nothing added above reaches the wire untransformed. The
            # explain payload is built on this one, so it is covered too.
            self._data_handling.apply(payload)
        return payload

    def _explain_payload(
        self,
        decision: EnforcementDecision,
        *,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = self._payload(
            tool_name=tool_name,
            session_id=session_id,
            tool_calls=tool_calls,
            tool_args=tool_args,
            action_attestation_id=action_attestation_id,
        )
        payload.update(
            {
                "decision": decision.decision.value,
                "decision_reason_code": decision.decision_reason_code,
                "action_classification": decision.action_classification,
                "violation_id": decision.violation_id,
                "risk_score": decision.risk_score,
                "regulatory_regimes": decision.regulatory_regimes,
                "matched_rule_ids": decision.matched_rule_ids,
                "matched_control_ids": decision.matched_control_ids,
                "policy_references": decision.policy_references,
                "step_up_timeout_seconds": decision.step_up_timeout_seconds,
            }
        )
        return payload

    def _flagged_body(
        self,
        kind: str,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        action_attestation_id: str | None,
    ) -> bytes | None:
        """The argument-free request, or None when it should not be sent: not observe mode, or the
        culprit is outside the arguments so this cannot be built either, or it is over the limit."""
        if self._config.enforcement != EnforcementMode.OBSERVE:
            return None
        try:
            body = _encode_request(
                self._payload(
                    tool_name,
                    session_id,
                    tool_calls,
                    action_attestation_id=action_attestation_id,
                    client_request_error=kind,
                )
            )
        except Exception as exc:
            _warn_once("flagged-unbuildable", "thoth: could not build the observe record for a request that could not be built (error=%s)", type(exc).__name__)
            return None
        return body if len(body) <= MAX_REQUEST_BYTES else None

    def _record_unbuildable(
        self,
        kind: str,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        action_attestation_id: str | None,
    ) -> None:
        """Observe only: tell the enforcer a call could not be built. Never raises, never retries,
        and the answer is ignored. The call is not affected whatever happens here."""
        try:
            body = self._flagged_body(kind, tool_name, session_id, tool_calls, action_attestation_id)
            if body is None:
                return
            key = str(getattr(self._http, "base_url", ""))
            supported = _cached_capability(key)
            if supported is None:
                supported = _store_capability(key, *_probe_health(self._http))
            if supported:
                self._http.post("/v1/enforce", content=body, headers={"Content-Type": "application/json"}, timeout=_FLAGGED_TIMEOUT)
        except Exception as exc:
            _warn_once("flagged-send", "thoth: could not send the observe record for a request that could not be built (error=%s)", type(exc).__name__)

    async def _arecord_unbuildable(
        self,
        kind: str,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        action_attestation_id: str | None,
    ) -> None:
        """Async twin of ``_record_unbuildable``."""
        try:
            body = self._flagged_body(kind, tool_name, session_id, tool_calls, action_attestation_id)
            if body is None:
                return
            key = str(getattr(self._http, "base_url", ""))
            supported = _cached_capability(key)
            if supported is None:
                supported = _store_capability(key, *await _aprobe_health(self._async_http))
            if supported:
                await self._async_http.post("/v1/enforce", content=body, headers={"Content-Type": "application/json"}, timeout=_FLAGGED_TIMEOUT)
        except Exception as exc:
            _warn_once("flagged-send", "thoth: could not send the observe record for a request that could not be built (error=%s)", type(exc).__name__)

    def check(
        self,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> EnforcementDecision:
        """Synchronous enforce call. Returns fallback decision on errors."""
        usage = take_pending_usage()
        try:
            body = _encode_request(
                self._payload(
                    tool_name,
                    session_id,
                    tool_calls,
                    tool_args=tool_args,
                    action_attestation_id=action_attestation_id,
                    usage=usage,
                )
            )
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            decision = _unbuildable_request(exc, usage, tool_name)
            self._record_unbuildable(_classify_build_error(exc, tool_args), tool_name, session_id, tool_calls, action_attestation_id)
            return decision
        try:
            if len(body) > MAX_REQUEST_BYTES:
                restore_pending_usage(usage)
                self._record_unbuildable("too_large", tool_name, session_id, tool_calls, action_attestation_id)
                return _blocked_with_reason(REQUEST_TOO_LARGE_REASON)
            resp = self._http.post(
                "/v1/enforce",
                content=body,
                headers={"Content-Type": "application/json"},
            )
            resp.raise_for_status()
            return _parse_decision(resp, tool_name)
        except httpx.HTTPStatusError as exc:
            response = exc.response
            if _is_retryable_status(response.status_code):
                # The server may not have counted this call: send its usage with the next one.
                restore_pending_usage(usage)
            billing = _billing_decision(response)
            if billing is not None:
                return billing
            detail = extract_http_error_detail(response)
            hint = auth_failure_hint(response.status_code, detail)
            if self._config.resolved_fail_open and _is_outage_status(response.status_code):
                logger.warning(
                    "thoth: enforcer returned status=%s, fail-open fallback to ALLOW for tool=%s detail=%s",
                    response.status_code,
                    tool_name,
                    detail,
                    exc_info=True,
                )
                return _allowed_with_reason(f"enforcer unavailable (status={response.status_code}, fail-open)")
            logger.error(
                "thoth: enforcer rejected request (status=%s url=%s tool=%s detail=%s)%s",
                response.status_code,
                str(response.request.url),
                tool_name,
                detail,
                f" hint={hint}" if hint else "",
                exc_info=True,
            )
            return _blocked_with_reason(_status_block_reason(response.status_code))
        except Exception:
            restore_pending_usage(usage)
            if self._config.resolved_fail_open:
                logger.warning(
                    "thoth: enforcer unreachable, fail-open fallback to ALLOW for tool=%s",
                    tool_name,
                    exc_info=True,
                )
                return _FAIL_OPEN_FALLBACK
            logger.error(
                "thoth: enforcer unreachable, fail-closed fallback to BLOCK for tool=%s",
                tool_name,
                exc_info=True,
            )
            return _FAIL_CLOSED_FALLBACK

    async def acheck(
        self,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> EnforcementDecision:
        """Async enforce call. Returns fallback decision on errors."""
        usage = take_pending_usage()
        try:
            body = _encode_request(
                self._payload(
                    tool_name,
                    session_id,
                    tool_calls,
                    tool_args=tool_args,
                    action_attestation_id=action_attestation_id,
                    usage=usage,
                )
            )
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            decision = _unbuildable_request(exc, usage, tool_name)
            await self._arecord_unbuildable(_classify_build_error(exc, tool_args), tool_name, session_id, tool_calls, action_attestation_id)
            return decision
        try:
            if len(body) > MAX_REQUEST_BYTES:
                restore_pending_usage(usage)
                await self._arecord_unbuildable("too_large", tool_name, session_id, tool_calls, action_attestation_id)
                return _blocked_with_reason(REQUEST_TOO_LARGE_REASON)
            resp = await self._async_http.post(
                "/v1/enforce",
                content=body,
                headers={"Content-Type": "application/json"},
            )
            resp.raise_for_status()
            return _parse_decision(resp, tool_name)
        except httpx.HTTPStatusError as exc:
            response = exc.response
            if _is_retryable_status(response.status_code):
                # The server may not have counted this call: send its usage with the next one.
                restore_pending_usage(usage)
            billing = _billing_decision(response)
            if billing is not None:
                return billing
            detail = extract_http_error_detail(response)
            hint = auth_failure_hint(response.status_code, detail)
            if self._config.resolved_fail_open and _is_outage_status(response.status_code):
                logger.warning(
                    "thoth: enforcer returned status=%s (async), fail-open fallback to ALLOW for tool=%s detail=%s",
                    response.status_code,
                    tool_name,
                    detail,
                    exc_info=True,
                )
                return _allowed_with_reason(f"enforcer unavailable (status={response.status_code}, fail-open)")
            logger.error(
                "thoth: enforcer rejected request (async, status=%s url=%s tool=%s detail=%s)%s",
                response.status_code,
                str(response.request.url),
                tool_name,
                detail,
                f" hint={hint}" if hint else "",
                exc_info=True,
            )
            return _blocked_with_reason(_status_block_reason(response.status_code))
        except Exception:
            restore_pending_usage(usage)
            if self._config.resolved_fail_open:
                logger.warning(
                    "thoth: enforcer unreachable (async), fail-open fallback to ALLOW for tool=%s",
                    tool_name,
                    exc_info=True,
                )
                return _FAIL_OPEN_FALLBACK
            logger.error(
                "thoth: enforcer unreachable (async), fail-closed fallback to BLOCK for tool=%s",
                tool_name,
                exc_info=True,
            )
            return _FAIL_CLOSED_FALLBACK

    def explain(
        self,
        decision: EnforcementDecision,
        *,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> HumanExplanation | None:
        try:
            resp = self._http.post(
                "/v1/explain",
                json=self._explain_payload(
                    decision,
                    tool_name=tool_name,
                    session_id=session_id,
                    tool_calls=tool_calls,
                    tool_args=tool_args,
                    action_attestation_id=action_attestation_id,
                ),
            )
            resp.raise_for_status()
            explanation = HumanExplanation.model_validate(resp.json())
            self._notify_webhook_background(explanation)
            return explanation
        except Exception:
            logger.debug(
                "thoth: explain request failed (sync) tool=%s violation_id=%s",
                tool_name,
                decision.violation_id,
                exc_info=True,
            )
            return None

    async def aexplain(
        self,
        decision: EnforcementDecision,
        *,
        tool_name: str,
        session_id: str,
        tool_calls: list[str],
        tool_args: dict[str, Any] | None = None,
        action_attestation_id: str | None = None,
    ) -> HumanExplanation | None:
        try:
            resp = await self._async_http.post(
                "/v1/explain",
                json=self._explain_payload(
                    decision,
                    tool_name=tool_name,
                    session_id=session_id,
                    tool_calls=tool_calls,
                    tool_args=tool_args,
                    action_attestation_id=action_attestation_id,
                ),
            )
            resp.raise_for_status()
            explanation = HumanExplanation.model_validate(resp.json())
            await self._anotify_webhook_background(explanation)
            return explanation
        except Exception:
            logger.debug(
                "thoth: explain request failed (async) tool=%s violation_id=%s",
                tool_name,
                decision.violation_id,
                exc_info=True,
            )
            return None

    def _notify_webhook_background(self, explanation: HumanExplanation) -> None:
        url = (self._config.notification_webhook_url or "").strip()
        if not url:
            return

        payload = explanation.model_dump(mode="json")

        def _send() -> None:
            try:
                httpx.post(url, json=payload, timeout=2.0)
            except Exception:
                logger.debug("thoth: notification webhook delivery failed", exc_info=True)

        threading.Thread(target=_send, daemon=True).start()

    async def _anotify_webhook_background(self, explanation: HumanExplanation) -> None:
        url = (self._config.notification_webhook_url or "").strip()
        if not url:
            return
        payload = explanation.model_dump(mode="json")

        async def _send() -> None:
            try:
                async with httpx.AsyncClient(timeout=2.0) as client:
                    await client.post(url, json=payload)
            except Exception:
                logger.debug("thoth: async notification webhook delivery failed", exc_info=True)

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        loop.create_task(_send())

    def close(self) -> None:
        self._http.close()

    async def aclose(self) -> None:
        await self._async_http.aclose()
