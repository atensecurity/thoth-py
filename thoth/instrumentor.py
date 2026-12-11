# thoth/instrumentor.py
from __future__ import annotations

import inspect
import os
from typing import Any, cast

from thoth._context import _CURRENT_SESSION
from thoth.emitter import HttpEmitter
from thoth.enforcer_client import EnforcerClient
from thoth.logging_config import configure_thoth_logging_from_env
from thoth.models import DEFAULT_API_URL, EnforcementMode, ThothConfig
from thoth.session import SessionContext
from thoth.step_up import StepUpClient
from thoth.tool_inventory import publish_tool_inventory
from thoth.tracer import Tracer


def _join_tool_path(prefix: str, leaf: str) -> str:
    leaf = leaf.strip()
    if not prefix:
        return leaf
    if not leaf:
        return prefix
    return f"{prefix}.{leaf}"


def _should_include_attr(attr_name: str, *, include_private: bool) -> bool:
    if attr_name.startswith("__"):
        return False
    if not include_private and attr_name.startswith("_"):
        return False
    return True


def _instrument_toolchain_node(
    node: Any,
    tracer: Tracer,
    *,
    path: str,
    include_private: bool,
    max_depth: int | None,
    seen: set[int],
) -> Any:
    if callable(node) and not isinstance(node, type):
        tool_name = path or getattr(node, "__name__", "tool")
        return tracer.wrap_tool(tool_name, node)

    if max_depth is not None and max_depth <= 0:
        return node
    next_depth = None if max_depth is None else max_depth - 1

    node_id = id(node)
    if node_id in seen:
        return node

    if isinstance(node, dict):
        seen.add(node_id)
        for key, value in list(node.items()):
            child_path = _join_tool_path(path, str(key))
            node[key] = _instrument_toolchain_node(
                value,
                tracer,
                path=child_path,
                include_private=include_private,
                max_depth=next_depth,
                seen=seen,
            )
        return node

    if isinstance(node, list):
        seen.add(node_id)
        for idx, value in enumerate(node):
            child_path = _join_tool_path(path, str(idx))
            node[idx] = _instrument_toolchain_node(
                value,
                tracer,
                path=child_path,
                include_private=include_private,
                max_depth=next_depth,
                seen=seen,
            )
        return node

    if not hasattr(node, "__dict__"):
        return node

    seen.add(node_id)
    wrapped_methods: set[str] = set()
    for attr_name, class_attr in inspect.getmembers(type(node)):
        if not _should_include_attr(attr_name, include_private=include_private):
            continue
        if not inspect.isroutine(class_attr):
            continue
        try:
            bound_attr = getattr(node, attr_name)
        except Exception:
            continue
        if not callable(bound_attr):
            continue
        tool_name = _join_tool_path(path, attr_name)
        wrapped = tracer.wrap_tool(tool_name, bound_attr)
        try:
            setattr(node, attr_name, wrapped)
            wrapped_methods.add(attr_name)
        except Exception:
            continue

    for attr_name, attr_value in list(vars(node).items()):
        if attr_name in wrapped_methods:
            continue
        if not _should_include_attr(attr_name, include_private=include_private):
            continue
        child_path = _join_tool_path(path, attr_name)
        wrapped_value = _instrument_toolchain_node(
            attr_value,
            tracer,
            path=child_path,
            include_private=include_private,
            max_depth=next_depth,
            seen=seen,
        )
        if wrapped_value is attr_value:
            continue
        try:
            setattr(node, attr_name, wrapped_value)
        except Exception:
            continue
    return node


def _collect_toolchain_callables(
    node: Any,
    *,
    path: str,
    include_private: bool,
    max_depth: int | None,
    seen: set[int],
    out: dict[str, Any],
) -> None:
    if callable(node) and not isinstance(node, type):
        if path:
            out[path] = node
        return

    if max_depth is not None and max_depth <= 0:
        return
    next_depth = None if max_depth is None else max_depth - 1

    node_id = id(node)
    if node_id in seen:
        return

    if isinstance(node, dict):
        seen.add(node_id)
        for key, value in list(node.items()):
            child_path = _join_tool_path(path, str(key))
            _collect_toolchain_callables(
                value,
                path=child_path,
                include_private=include_private,
                max_depth=next_depth,
                seen=seen,
                out=out,
            )
        return

    if isinstance(node, list):
        seen.add(node_id)
        for idx, value in enumerate(node):
            child_path = _join_tool_path(path, str(idx))
            _collect_toolchain_callables(
                value,
                path=child_path,
                include_private=include_private,
                max_depth=next_depth,
                seen=seen,
                out=out,
            )
        return

    if not hasattr(node, "__dict__"):
        return

    seen.add(node_id)
    routine_attrs: set[str] = set()
    for attr_name, class_attr in inspect.getmembers(type(node)):
        if not _should_include_attr(attr_name, include_private=include_private):
            continue
        if not inspect.isroutine(class_attr):
            continue
        try:
            bound_attr = getattr(node, attr_name)
        except Exception:
            continue
        if not callable(bound_attr):
            continue
        tool_name = _join_tool_path(path, attr_name)
        out[tool_name] = bound_attr
        routine_attrs.add(attr_name)

    for attr_name, attr_value in list(vars(node).items()):
        if attr_name in routine_attrs:
            continue
        if not _should_include_attr(attr_name, include_private=include_private):
            continue
        child_path = _join_tool_path(path, attr_name)
        _collect_toolchain_callables(
            attr_value,
            path=child_path,
            include_private=include_private,
            max_depth=next_depth,
            seen=seen,
            out=out,
        )


def _build_components(
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str,
    enforcement: str,
    api_key: str | None,
    api_url: str | None,
    session_id: str | None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
) -> tuple[ThothConfig, SessionContext, HttpEmitter, EnforcerClient, StepUpClient, Tracer]:
    """Construct the full Thoth component stack from caller parameters."""
    configure_thoth_logging_from_env()
    resolved_api_key = api_key or os.getenv("THOTH_API_KEY")
    resolved_event_ingest_token = event_ingest_token or os.getenv("THOTH_EVENT_INGEST_TOKEN")
    resolved_api_url = (api_url or os.getenv("THOTH_API_URL") or "").strip() or DEFAULT_API_URL
    resolved_environment = (environment or os.getenv("THOTH_ENVIRONMENT") or "prod").strip().lower() or "prod"
    config = ThothConfig(
        agent_id=agent_id,
        approved_scope=approved_scope,
        tenant_id=tenant_id,
        user_id=user_id,
        enforcement=EnforcementMode(enforcement),
        api_key=resolved_api_key,
        event_ingest_token=resolved_event_ingest_token,
        api_url=resolved_api_url,
        session_intent=session_intent,
        purpose=purpose,
        data_classification=data_classification,
        task_context=task_context or {},
        identity_binding=identity_binding or {},
        auth_context=auth_context or {},
        delegation_context=delegation_context or {},
        model_name=model_name,
        model_provider=model_provider,
        model_artifact_id=model_artifact_id,
        model_artifact_version=model_artifact_version,
        mcp_runtime_identity=mcp_runtime_identity,
        request_metadata=request_metadata or {},
        environment=resolved_environment,
        enforcement_trace_id=enforcement_trace_id,
        data_handling_tool_arguments=data_handling_tool_arguments,
        data_handling_prompts=data_handling_prompts,
        data_handling_salt=data_handling_salt,
    )
    session = SessionContext(config, session_id=session_id)
    _CURRENT_SESSION.set(session)
    emitter = HttpEmitter(
        api_url=config.resolved_api_url,
        api_key=resolved_api_key or "",
        event_ingest_token=config.resolved_event_ingest_token,
    )
    enforcer = EnforcerClient(config)
    step_up = StepUpClient(config)
    tracer = Tracer(config=config, session=session, emitter=emitter, enforcer=enforcer, step_up=step_up)
    return config, session, emitter, enforcer, step_up, tracer


def instrument(
    agent: Any,
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str = "system",
    enforcement: str = "block",
    api_key: str | None = None,
    api_url: str | None = None,
    session_id: str | None = None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
) -> Any:
    """
    Instrument an AI agent with Thoth governance.
    Wraps all tools with enforce/emit hooks. Returns the same agent object.

    Args:
        session_intent: Declares the purpose of this session for HIPAA minimum-necessary
            enforcement. When the active compliance pack defines ``session_scopes``,
            tools outside the declared intent scope are step-up-challenged even if
            they appear in ``approved_scope``. Example: ``"phi_eligibility_check"``.
    """
    _, _, _, _, _, tracer = _build_components(
        agent_id,
        approved_scope,
        tenant_id,
        user_id,
        enforcement,
        api_key,
        api_url,
        session_id,
        session_intent,
        purpose,
        data_classification,
        task_context,
        identity_binding,
        auth_context,
        delegation_context,
        model_name,
        model_provider,
        model_artifact_id,
        model_artifact_version,
        mcp_runtime_identity,
        request_metadata,
        environment,
        enforcement_trace_id,
        event_ingest_token,
        data_handling_tool_arguments,
        data_handling_prompts,
        data_handling_salt,
    )
    publish_tool_inventory(agent, tenant_id=tenant_id, agent_id=agent_id, api_url=api_url, api_key=api_key)
    _wrap_agent_tools(agent, tracer)
    return agent


def instrument_anthropic(
    tool_fns: dict[str, Any],
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str = "system",
    enforcement: str = "block",
    api_key: str | None = None,
    api_url: str | None = None,
    session_id: str | None = None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
) -> dict[str, Any]:
    """Instrument tool functions for use in an Anthropic Claude agentic loop.

    Wraps each callable in *tool_fns* with policy enforcement and behavioral
    event emission. Returns a new dict with the same keys but governed callables.

    Args:
        tool_fns: Mapping of tool name → callable (receives the ``input`` dict
            from a Claude ``tool_use`` content block).
        agent_id: Unique identifier for this agent.
        approved_scope: List of tool names that are in-policy.
        tenant_id: Your Thoth tenant identifier.
        user_id: User initiating the session. Defaults to ``"system"``.
        enforcement: Kept for compatibility; it only labels the request
            (default: ``"block"``). Whether the agent observes or enforces is
            set in Thoth for the agent, and the SDK applies Thoth's decision.
        api_key: Thoth API key (or set ``THOTH_API_KEY`` env var).
        api_url: Optional tenant API base URL for both event ingestion and
            policy checks.
        session_id: Optional session ID; generated automatically if omitted.
        session_intent: Declares the purpose of this session for HIPAA
            minimum-necessary enforcement (e.g. ``"phi_eligibility_check"``).

    Returns:
        Dict of governance-wrapped callables keyed by tool name.
    """
    _, _, _, _, _, tracer = _build_components(
        agent_id,
        approved_scope,
        tenant_id,
        user_id,
        enforcement,
        api_key,
        api_url,
        session_id,
        session_intent,
        purpose,
        data_classification,
        task_context,
        identity_binding,
        auth_context,
        delegation_context,
        model_name,
        model_provider,
        model_artifact_id,
        model_artifact_version,
        mcp_runtime_identity,
        request_metadata,
        environment,
        enforcement_trace_id,
        event_ingest_token,
        data_handling_tool_arguments,
        data_handling_prompts,
        data_handling_salt,
    )
    # Keep top-level copy semantics from previous SDK behavior.
    copied = dict(tool_fns)
    wrapped = _instrument_toolchain_node(
        copied,
        tracer,
        path="",
        include_private=False,
        max_depth=None,
        seen=set(),
    )
    return cast(dict[str, Any], wrapped)


def instrument_openai(
    tool_fns: dict[str, Any],
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str = "system",
    enforcement: str = "block",
    api_key: str | None = None,
    api_url: str | None = None,
    session_id: str | None = None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
) -> dict[str, Any]:
    """Instrument tool functions for use in an OpenAI tool-calling loop.

    Wraps each callable in *tool_fns* with policy enforcement and behavioral
    event emission. Returns a new dict with the same keys but governed callables.

    Args:
        tool_fns: Mapping of tool name → callable (receives the parsed
            arguments dict from an OpenAI ``tool_calls`` entry).
        agent_id: Unique identifier for this agent.
        approved_scope: List of tool names that are in-policy.
        tenant_id: Your Thoth tenant identifier.
        user_id: User initiating the session. Defaults to ``"system"``.
        enforcement: Kept for compatibility; it only labels the request
            (default: ``"block"``). Whether the agent observes or enforces is
            set in Thoth for the agent, and the SDK applies Thoth's decision.
        api_key: Thoth API key (or set ``THOTH_API_KEY`` env var).
        api_url: Optional tenant API base URL for both event ingestion and
            policy checks.
        session_id: Optional session ID; generated automatically if omitted.
        session_intent: Declares the purpose of this session for HIPAA
            minimum-necessary enforcement (e.g. ``"phi_eligibility_check"``).

    Returns:
        Dict of governance-wrapped callables keyed by tool name.
    """
    _, _, _, _, _, tracer = _build_components(
        agent_id,
        approved_scope,
        tenant_id,
        user_id,
        enforcement,
        api_key,
        api_url,
        session_id,
        session_intent,
        purpose,
        data_classification,
        task_context,
        identity_binding,
        auth_context,
        delegation_context,
        model_name,
        model_provider,
        model_artifact_id,
        model_artifact_version,
        mcp_runtime_identity,
        request_metadata,
        environment,
        enforcement_trace_id,
        event_ingest_token,
        data_handling_tool_arguments,
        data_handling_prompts,
        data_handling_salt,
    )
    # Keep top-level copy semantics from previous SDK behavior.
    copied = dict(tool_fns)
    wrapped = _instrument_toolchain_node(
        copied,
        tracer,
        path="",
        include_private=False,
        max_depth=None,
        seen=set(),
    )
    return cast(dict[str, Any], wrapped)


def instrument_toolchain(
    toolchain: Any,
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str = "system",
    enforcement: str = "block",
    api_key: str | None = None,
    api_url: str | None = None,
    session_id: str | None = None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
    include_private: bool = False,
    max_depth: int | None = None,
) -> Any:
    """Instrument nested toolchain callables from a single entry point.

    ``toolchain`` can be a dict/list/object graph. Public callables discovered
    recursively are wrapped with governance hooks and named by their dotted path
    (for example ``data_sources.aws.cloudtrail`` or ``tools.fetch_events``).
    When ``max_depth`` is ``None`` (default), traversal continues until the
    reachable graph is exhausted (cycles are skipped).
    """
    _, _, _, _, _, tracer = _build_components(
        agent_id,
        approved_scope,
        tenant_id,
        user_id,
        enforcement,
        api_key,
        api_url,
        session_id,
        session_intent,
        purpose,
        data_classification,
        task_context,
        identity_binding,
        auth_context,
        delegation_context,
        model_name,
        model_provider,
        model_artifact_id,
        model_artifact_version,
        mcp_runtime_identity,
        request_metadata,
        environment,
        enforcement_trace_id,
        event_ingest_token,
        data_handling_tool_arguments,
        data_handling_prompts,
        data_handling_salt,
    )
    return _instrument_toolchain_node(
        toolchain,
        tracer,
        path="",
        include_private=include_private,
        max_depth=max_depth,
        seen=set(),
    )


def toolchain_function_map(
    toolchain: Any,
    *,
    include_private: bool = False,
    max_depth: int | None = None,
) -> dict[str, Any]:
    """Build a function map from a toolchain object for frameworks like AutoGen.

    Names are derived from dotted traversal paths (for example
    ``search_docs`` or ``data_sources.cloudtrail``).
    """
    mapped: dict[str, Any] = {}
    _collect_toolchain_callables(
        toolchain,
        path="",
        include_private=include_private,
        max_depth=max_depth,
        seen=set(),
        out=mapped,
    )
    return mapped


def instrument_claude_agent_sdk(
    options: Any | None = None,
    *,
    agent_id: str,
    approved_scope: list[str],
    tenant_id: str,
    user_id: str = "system",
    enforcement: str = "block",
    api_key: str | None = None,
    api_url: str | None = None,
    session_id: str | None = None,
    session_intent: str | None = None,
    purpose: str | None = None,
    data_classification: str | None = None,
    task_context: dict[str, Any] | None = None,
    identity_binding: dict[str, Any] | None = None,
    auth_context: dict[str, Any] | None = None,
    delegation_context: dict[str, Any] | None = None,
    model_name: str | None = None,
    model_provider: str | None = None,
    model_artifact_id: str | None = None,
    model_artifact_version: str | None = None,
    mcp_runtime_identity: str | None = None,
    request_metadata: dict[str, Any] | None = None,
    environment: str | None = None,
    enforcement_trace_id: str | None = None,
    event_ingest_token: str | None = None,
    data_handling_tool_arguments: str | None = None,
    data_handling_prompts: str | None = None,
    data_handling_salt: str | None = None,
    emit_tool_lifecycle_hooks: bool = True,
) -> Any:
    """Instrument ``claude-agent-sdk`` options with Thoth governance.

    This wires Thoth into ``ClaudeAgentOptions.can_use_tool`` and can also
    attach lifecycle hooks for post-success/post-failure telemetry.

    Notes:
        ``claude-agent-sdk`` requires streaming mode for ``can_use_tool``
        callbacks. When calling ``claude_agent_sdk.query(...)``, pass prompt as
        an async iterable (not a plain string) when using this integration.
    """
    from thoth.integrations.claude_agent_sdk import instrument_claude_agent_sdk_options

    _, _, _, _, _, tracer = _build_components(
        agent_id,
        approved_scope,
        tenant_id,
        user_id,
        enforcement,
        api_key,
        api_url,
        session_id,
        session_intent,
        purpose,
        data_classification,
        task_context,
        identity_binding,
        auth_context,
        delegation_context,
        model_name,
        model_provider,
        model_artifact_id,
        model_artifact_version,
        mcp_runtime_identity,
        request_metadata,
        environment,
        enforcement_trace_id,
        event_ingest_token,
        data_handling_tool_arguments,
        data_handling_prompts,
        data_handling_salt,
    )
    return instrument_claude_agent_sdk_options(
        options,
        tracer,
        emit_tool_lifecycle_hooks=emit_tool_lifecycle_hooks,
    )


def _wrap_agent_tools(agent: Any, tracer: Tracer) -> None:
    """Wrap tools on common agent shapes. Extend for each framework."""
    tools = getattr(agent, "tools", None) or []

    # LangChain AgentExecutor duck-typing fallback.
    # If tools expose _run, ensure both run and _run are wrapped even when
    # langchain isn't importable in the current runtime.
    if any(hasattr(tool, "_run") for tool in tools):
        from thoth.integrations.langchain import wrap_langchain_agent

        wrap_langchain_agent(agent, tracer)
        return

    # LangChain AgentExecutor
    try:
        from langchain.agents import AgentExecutor  # type: ignore[import-not-found]

        if isinstance(agent, AgentExecutor):
            from thoth.integrations.langchain import wrap_langchain_agent

            wrap_langchain_agent(agent, tracer)
            return
    except ImportError:
        pass

    # CrewAI Agent
    try:
        from crewai import Agent as CrewAgent  # type: ignore[import-not-found]

        if isinstance(agent, CrewAgent):
            from thoth.integrations.crewai import wrap_crewai_agent

            wrap_crewai_agent(agent, tracer)
            return
    except ImportError:
        pass

    # Generic: any object with a .tools list
    if not tools:
        return

    for idx, tool in enumerate(tools):
        tool_name = getattr(tool, "name", None) or getattr(tool, "__name__", None) or str(tool)
        original_run = getattr(tool, "run", None) or (tool if callable(tool) else None)
        if original_run:
            wrapped = tracer.wrap_tool(tool_name, original_run)
            if hasattr(tool, "run"):
                tool.run = wrapped
            else:
                # Callable-only tools (plain functions/callables) cannot be
                # reliably patched via __call__; replace list entry directly.
                tools[idx] = wrapped
