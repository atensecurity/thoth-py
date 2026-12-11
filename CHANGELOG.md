# Changelog

All notable changes to `atensec-thoth` are documented in this file.

## Unreleased

### Changed

- **Upgrade note: the SDK now always applies Thoth's decision; the client's enforcement setting no
  longer changes it.** Until now, a client set to `enforcement="observe"` in code asked Thoth and
  then ran the tool whatever Thoth answered. Now a BLOCK refuses the call, a STEP_UP holds it until
  a person decides, a MODIFY applies the rewrite or refuses, and a DEFER refuses, whatever the
  client sets. If your code sets observe against an agent whose mode in Thoth is enforce, those
  calls are now blocked or held. To observe an agent, set its mode in Thoth: in the dashboard, with
  `thothctl agents mode set --agent-id <id> --mode observe`, with the Terraform resource
  `thoth_agent_enforcement`, or through the configuration MCP server's `preview_enforcement_mode`. A
  signed-in admin makes that change; an API key cannot move an agent toward observe, and the
  organisation's enforcement floor can forbid it. An agent observing in Thoth gets ALLOW, and what
  enforcing would have done is recorded in Thoth, so it loses nothing. The option stays for
  compatibility and only labels the request; set to anything other than `block`, the SDK logs one
  warning. The same applies to the `enforcement=` parameter of `instrument`, `instrument_anthropic`,
  `instrument_openai`, `instrument_toolchain`, `instrument_claude_agent_sdk` and
  `instrument_langgraph`; `step_up` and `progressive` were labels already. `thoth.init()` is
  unchanged: it always sent `block`. With observe set in code, an enforcer failure now blocks unless
  fail-open is set in code, and a call whose request cannot be built is blocked; it is still
  recorded without its arguments.

## 0.10.0 - 2026-12-11

### Changed

- **Upgrade note: fail-open is now set in code only.** The SDK no longer reads `THOTH_FAIL_OPEN`. If
  you turned fail-open on with that variable, set it in code: `fail_open=True`. If the variable is
  set, the SDK logs one warning, and enforcer failures block unless fail-open is set in code. The
  default is unchanged: off.
- **Upgrade note: a rate-limited check (HTTP 429) now blocks the call, whether or not fail-open is
  on.** The reason is `enforcer rate limited (status=429)`. Fail-open still covers network errors,
  timeouts and 5xx responses. Treat the refusal as temporary and retry the call later.
- **Upgrade note: the SDK no longer reads `THOTH_MOCK_MODE`.** The LangGraph integration always
  sends each tool call to Thoth. If the variable is set, the SDK logs one warning. To run an example
  or a test without a Thoth service, call `thoth.testing.instrument_langgraph_with_mocks(...)` in
  your code. It decides locally, records nothing and does not enforce policy.

## 0.9.1 - 2026-11-29

Requires platform: v0.6.44

### Fixed

- Observe mode now records a call whose request cannot be built when the SDK talks to the hosted API.
  Needs platform v0.6.44 or later.

## 0.9.0 - 2026-11-28

### Added

- In observe mode, a call whose request cannot be built is now recorded, so it appears in the
  would-have-blocked summary. The tool still runs, and the record carries no tool arguments. Needs a
  Thoth platform release that supports it.

## 0.8.0 - 2026-11-28

### Changed

- A request too large for Thoth to evaluate is refused in the SDK before it is sent: the call is
  blocked with the reason `enforcer_request_too_large`, whether or not fail-open is on.

### Fixed

- Security fix in fail-open handling. Upgrade if you use fail-open.
- Security fix in step-up handling. Upgrade.
- With the Anthropic Python package older than 1.0, `thoth.init()` no longer raises. It logs a
  warning that Anthropic tools are not governed and to upgrade to 1.x.

### Added

- `thoth.report_usage()` and `thoth.report_usage_from(response)` report the model usage behind a
  governed call, so a workspace's daily budget for the agent has something to count.
- Opt-in withholding of values at the source: set `data_handling_tool_arguments` (`hash`, `redact`
  or `drop`) and `data_handling_prompts` (`hash` or `drop`), or the `THOTH_DATA_HANDLING_*`
  environment variables. Needs the matching Thoth platform release.
- Local scanning when tool arguments are withheld: the SDK scans the arguments in your process and
  sends counts and categories only (`client_findings`), never values. The scanner's ruleset hash is
  `9e7e25ec9d1f280b12f6006726cfc9efdaf5a0dc24585b08eb513e140ff3ae46`; a workspace relies on the
  report only after it sets `accept_local_scan` and lists that hash in
  `accepted_scanner_ruleset_hashes`.
- Local scan adds two categories, `mrn` and `dob` (labelled medical record numbers and dates of
  birth). These are pattern detectors and make no compliance or PHI claim.

## 0.7.0 - 2026-11-06

### Fixed

- Security fix in argument handling for calls Thoth modifies or redacts. Upgrade.
- Observe mode now sends each call to Thoth, which records what would have been held or blocked.
  The tool always runs with its original arguments.
- The copy of the tool arguments sent to Thoth keeps its structure (Pydantic models, dataclasses,
  sets and enums), so a policy sees the same fields the tool does.
- `ThothPolicyViolation` and `ThothDeferredError` can be copied and pickled.
- `wrap_autogen_tools` takes the Thoth settings as its docstring showed.

### Added

- `thoth.init()` now also governs the Anthropic client's tools, including the tool runner,
  `@beta_tool` functions and MCP tools.
- `thoth.init()` now also governs AG2 (1.x) function tools.

### Changed

- An explicit `api_url` now wins over `THOTH_API_URL`, the same order the TypeScript and Go SDKs use.
- `api_url` defaults to `https://api.atensecurity.com`, the API for trial and self-serve
  workspaces. Enterprise workspaces keep setting their own host.
- The `autogen` extra now installs AG2 (`ag2>=1.0`), and an `ag2` extra is added.

## 0.6.0 - 2026-10-31

### Fixed

- `acting_for(user, session_id=...)`: two users who name the same session never share one in Thoth.
- Security fix in the Claude Agent SDK integration (`instrument_claude_agent_sdk_options`). Upgrade.

### Added

- `thoth.init()`: one call at startup governs every LangChain tool in the process, including the
  tools LangGraph's `ToolNode` runs. `thoth.shutdown()` removes the hooks.
- `thoth.init()` now also governs MCP tool calls made with the `mcp` package, the Claude Agent SDK,
  Strands Agents, Microsoft Agent Framework, Google ADK, Pydantic AI, CrewAI and the OpenAI Agents
  SDK. A refused call never runs.
- OpenAI Agents SDK: local shell, computer and apply_patch tools are not covered by this hook.
- `thoth.acting_for(user_id, session_id=None)`: a block in which governed tools act for that user,
  in one session.

## 0.5.25 - 2026-10-23

### Added

- Billing errors: when Thoth answers with a billing error (governed actions used up, trial ended,
  or payment overdue), the call is blocked with Thoth's message and the reason code
  `billing_<code>`. `fail_open` does not apply to billing errors.
- Approval link: while a call waits on a step-up hold, the SDK logs where a reviewer approves or
  denies it.

## 0.5.24 - 2026-10-18

### Added

- Tool inventory: on instrumentation, the SDK sends each tool's name, description and input-schema
  structure to your Thoth API, so Thoth can propose an effect class for an admin to confirm.
  Proposals are advisory: only an admin's confirmation changes decisions.

### Privacy

- Schema default and example values are removed before sending. Descriptions are sent as written,
  so keep secrets out of tool metadata.
- Set `THOTH_TOOL_INVENTORY=off` to disable collection.

## 0.5.23 - 2026-09-18

### Fixed

- Telemetry now reports the real decision outcome, with its reason codes and decision evidence.
- A resolved `STEP_UP` keeps its initial policy evidence and its terminal receipt.

### Security

- Security fix in how the SDK checks a server response against its request. Upgrade.

### Added

- `EnforcementDecision` and the policy exceptions gain an optional `terminal_receipt` field.
- Claude Agent SDK post-success and post-failure hooks now carry decision context.

## 0.5.22 - 2026-09-11

### Added

- First-class LangGraph support through `instrument_langgraph()`, `instrument_tool_node()` and
  `@thoth_graph`.
- Per-action attestation IDs across authorization, lifecycle events, policy errors and decision
  evidence.
- Model, authentication and delegation context on authorization requests.
- Human-explanation retrieval for blocked and step-up decisions.

### Fixed

- Unresolved or malformed step-up results are rejected without executing the tool.
- Callable-only tool collections and LangChain-style duck-typed tools are governed.

### Changed

- Telemetry retained by default is limited to an explicit allowlist; tool arguments, free-text
  context and results are not retained.
- Telemetry delivery retries never re-execute a governed tool. `close(timeout=...)` gives a bounded
  shutdown.

## 0.5.21 - 2026-06-20

### Changed

- Added an opt-in fail-open mode via `ThothConfig.fail_open` for when Thoth cannot be reached.
  Authentication failures always block. (The `THOTH_FAIL_OPEN` variable this release also read is
  no longer read from 0.10.0.)
- Added LangGraph instrumentation APIs: `instrument_langgraph()`, `instrument_tool_node()` and
  `@thoth_graph`.
- Added a local development mode.
- Added `ThothDeferredError`, raised for a deferred call without executing the tool.
- Fixed wrapping of callable-only tool entries and LangChain-style duck-typed tools, so they are
  governed.

## 0.5.20 - 2026-06-15

### Added

- A LangGraph runtime enforcement example, a companion policy example and a cookbook notebook.
- A reusable GitHub Action for static policy checks against Python agent tool-call patterns.

## 0.1.17 - 2026-05-18

### Added

- `instrument_toolchain()` for one-call instrumentation of nested toolchains.
- `toolchain_function_map()` to derive framework function maps from governed toolchain objects.

### Changed

- `instrument_anthropic()` and `instrument_openai()` wrap nested callables by dotted path names.

## 0.1.16 - 2026-05-14

### Changed

- The package is named `atensec-thoth` (previously `aten-thoth`).
- Added handling for `MODIFY` and `DEFER` decisions: `MODIFY` can rewrite tool arguments before
  execution, and `DEFER` raises `ThothPolicyViolation` with defer timeout context.
- Older decision names are normalized (`DENY` to `BLOCK`, `CHALLENGE`/`ESCALATE` to `STEP_UP`,
  `TRANSFORM` to `MODIFY`, `HOLD` to `DEFER`).
- Wrapped async tools use async checks end to end.
- More policy context can be passed with each call: `environment`, `session_intent`, `purpose`,
  `data_classification` and `task_context`.
- Clearer error messages for 401 and 403 responses.

## 0.5.10 - 2026-05-05

Maintenance release.
