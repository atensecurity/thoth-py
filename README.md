# Thoth SDK

Thoth SDK instruments your AI agents for governance, policy enforcement, and behavioral monitoring.
Every tool call is evaluated against your organization's security policies in <100ms — blocking,
stepping up for human approval, or silently observing based on your configured enforcement mode.

**Package name:** `atensec-thoth` | **PyPI:** `pip install atensec-thoth`

---

## Table of Contents

1. [Installation](#installation)
2. [Quick Start](#quick-start)
3. [What's New Since 0.1.15](#whats-new-since-0115)
4. [Legacy Compatibility (`ThothClient`)](#legacy-compatibility-thothclient)
5. [How It Works](#how-it-works)
6. [Integration Examples](#integration-examples)
   - [LangChain AgentExecutor](#langchain-agentexecutor)
   - [LangGraph](#langgraph)
   - [Claude Agent SDK (`query`)](#claude-agent-sdk-query)
   - [OpenAI Function Calling](#openai-function-calling)
   - [Anthropic Claude](#anthropic-claude)
   - [CrewAI](#crewai)
   - [AG2 and AutoGen](#ag2-and-autogen)
   - [Custom Tools (Generic)](#custom-tools-generic)
7. [Enforcement Modes](#enforcement-modes)
8. [Policy Decisions](#policy-decisions)
9. [Handling Violations](#handling-violations)
10. [Step-Up Authentication](#step-up-authentication)
11. [Session Inspection](#session-inspection)
12. [Withholding Values From Thoth](#withholding-values-from-thoth)
13. [Configuration Reference](#configuration-reference)
14. [Dashboard](#dashboard)

---

## Installation

```bash
pip install atensec-thoth
```

**With LangChain / LangGraph support:**

```bash
pip install "atensec-thoth[langchain]"
```

**With OpenAI support:**

```bash
pip install "atensec-thoth[openai]"
```

**With Claude Agent SDK support:**

```bash
pip install "atensec-thoth[claude]"
```

**With AG2 support** (`autogen` installs the same):

```bash
pip install "atensec-thoth[ag2]"
```

**Requirements:** Python 3.12+

---

## Quick Start

**1. Get your API key** from your Thoth dashboard at `https://<tenant>.<apex-domain>` under
**Settings → API Keys**.

**2. Set environment variables:**

```bash
export THOTH_API_KEY="thoth_live_..."
export THOTH_API_URL="https://api.atensecurity.com" # optional: trial and self-serve default; Enterprise: your enforce. host
```

**3. Supported agent frameworks: one call, no tool changes.**

```python
import thoth

thoth.init()  # reads THOTH_AGENT_ID, THOTH_TENANT_ID, THOTH_API_URL, THOTH_API_KEY

# Every tool of each supported framework in the process is now checked before
# it runs, including tools defined before init(). Run each request for the
# user it serves:
with thoth.acting_for("alice@example.com"):
    graph.invoke({"messages": [("user", "Summarize Q4 orders")]})
```

`init()` governs these frameworks, whichever are installed:

- LangChain and LangGraph (including the tools LangGraph's `ToolNode` runs)
- OpenAI Agents SDK function tools
- CrewAI
- Pydantic AI
- Google ADK
- Microsoft Agent Framework
- Strands Agents
- Claude Agent SDK (`query()` and `ClaudeSDKClient`, including tools in
  `allowed_tools`)
- MCP tool calls made with `mcp`'s `ClientSession.call_tool`, directly or
  through a framework's MCP adapter (a call a framework already checked isn't
  checked twice)

The agent's observe or enforce mode is set in Thoth, not in code. Without
`approved_scope`, keep the agent in observe until an admin confirms its tools:
in enforce mode, a call with no approved scope and no risk score is held for
approval. A refused LangChain tool raises `ThothPolicyViolation`; in the other
frameworks the model or agent gets "Thoth refused this call: <reason>", as
those frameworks report tool errors (the Claude Agent SDK denies the call with
that reason). Either way the tool does not run. The OpenAI Agents SDK's local
shell, computer and apply_patch tools don't run through function tools and are
not covered by `init()`; a result CrewAI serves from its tool cache doesn't
run the tool and isn't checked again.

**Other agents: instrument the agent object.**

```python
import os
import thoth

# Instrument your agent — returns the same object, mutated in-place
agent = thoth.instrument(
    agent,
    agent_id="document-summarizer",
    approved_scope=["read_file", "summarize"],   # tools outside this list are blocked
    tenant_id=os.environ["THOTH_TENANT_ID"],
    api_url=os.environ["THOTH_API_URL"],
    user_id="alice@example.com",
    enforcement="block",   # default deny
    # api_key set via THOTH_API_KEY env var
)

# Every tool call is now governed — no other changes required
result = agent.run("Summarize the attached document and send it to the team.")
```

That's it. No AWS credentials, no infrastructure setup — the SDK sends events and enforcement
requests over HTTPS to your tenant API URL.

---

## What's New Since 0.1.15

If you're upgrading from `0.1.15`, these are the material integration changes:

- **Package publish target is now `atensec-thoth`** (docs/examples updated accordingly).
- **Decision model expanded** beyond `ALLOW/BLOCK/STEP_UP`:
  - `MODIFY`: enforcer can sanitize/transform tool args before execution.
  - `DEFER`: enforcer can defer execution with retry guidance.
- **Decision envelope context surfaced end-to-end**:
  - `decision_reason_code`, `action_classification`, `authorization_decision`
  - `risk_score`, `latency_ms`, `pack_id`, `pack_version`, `rule_version`
  - `matched_rule_ids`, `matched_control_ids`, `regulatory_regimes`, `policy_references`, `model_signals`
  - `fastml_features`, `score_components`, `top_contributors`, `decision_evidence`, `receipt`
- **Async tool wrappers use async enforcement path** (`acheck`) and preserve sync/async behavior.
- **Structured tool metadata emission** now includes normalized `tool_call` payload and result summaries.
- **Enforcer payload now includes richer context** when provided:
  - `tool_args`, `environment`, `enforcement_trace_id`
  - `session_intent`, `purpose`, `data_classification`, `task_context`
- **Release automation moved to tag-driven public workflow** in `atensecurity/thoth-py`, with release notes sourced from `CHANGELOG.md`.

---

## Legacy Compatibility (`ThothClient`)

`thoth.instrument()`, `thoth.instrument_toolchain()`, `thoth.toolchain_function_map()`,
`thoth.instrument_anthropic()`, and `thoth.instrument_openai()` are the
preferred APIs for new integrations.

`ThothClient` is still exported for backward compatibility with older examples and wrappers:

```python
from thoth import ThothClient

client = ThothClient(
    agent_id="document-summarizer",
    approved_scope=["read_file", "summarize"],
    tenant_id="acme-corp",
    api_url="https://enforce.acme.example",
)

agent = client.wrap(agent)  # legacy alias for client.instrument(agent)
```

For new code, prefer the module-level APIs shown in Quick Start.

---

## How It Works

```
Agent calls tool
      │
      ▼
 Thoth intercepts (wrap_tool)
      │
      ├── Emits TOOL_CALL_PRE event → Aten API (async, non-blocking)
      │
      ├── Calls enforcer /v1/enforce
      │        │
      │        ├── ALLOW   → tool executes normally
      │        ├── STEP_UP → waits for human approval (polls /v1/enforce/hold/{token})
      │        └── BLOCK   → raises ThothPolicyViolation
      │
      ├── Tool executes (if allowed)
      │
      └── Emits TOOL_CALL_POST event → Aten API (async, non-blocking)
```

Events are batched and flushed to the Aten ingest API in a background daemon thread with
at-most-10 per batch. If the enforcer is unreachable, Thoth fails closed (BLOCK) and logs a
warning. Tool execution is prevented until policy checks are reachable again.

---

## Integration Examples

### LangChain AgentExecutor

Thoth detects `AgentExecutor` automatically and wraps both `tool.run` and `tool._run`:

```python
from langchain.agents import AgentExecutor, create_openai_tools_agent
from langchain_openai import ChatOpenAI
from langchain.tools import tool
import thoth

@tool
def web_search(query: str) -> str:
    """Search the web for current information."""
    ...

@tool
def read_file(path: str) -> str:
    """Read a file from the local filesystem."""
    ...

llm = ChatOpenAI(model="gpt-4o")
agent = create_openai_tools_agent(llm, tools=[web_search, read_file], prompt=...)
executor = AgentExecutor(agent=agent, tools=[web_search, read_file])

# One call instruments all tools
executor = thoth.instrument(
    executor,
    agent_id="research-agent",
    approved_scope=["web_search", "read_file"],
    tenant_id="acme-corp",
    user_id="bob@acme.com",
    enforcement="block",
)

# Now every tool invocation is policy-checked
result = executor.invoke({"input": "Find recent SEC filings for AAPL"})
```

### LangGraph

`thoth.init()` (see Quick Start) governs a LangGraph agent's tools with no other code. To
govern one graph explicitly instead, use `thoth.instrument_langgraph(graph, ...)`. The
low-level API below wraps each tool callable with `Tracer.wrap_tool`:

```python
import os
import thoth
from thoth.models import ThothConfig, EnforcementMode
from thoth.session import SessionContext
from thoth.emitter import HttpEmitter
from thoth.enforcer_client import EnforcerClient
from thoth.step_up import StepUpClient
from thoth.tracer import Tracer
from langchain_anthropic import ChatAnthropic
from langchain_core.tools import tool
from langgraph.prebuilt import create_react_agent

@tool
def search_database(query: str) -> str:
    """Search the internal knowledge base."""
    ...

@tool
def send_slack_message(channel: str, message: str) -> str:
    """Post a message to Slack."""
    ...

api_key = os.environ["THOTH_API_KEY"]
config = ThothConfig(
    agent_id="langgraph-analyst",
    approved_scope=["search_database", "send_slack_message"],
    tenant_id=os.environ["THOTH_TENANT_ID"],
    user_id="alice@acme.com",
    enforcement=EnforcementMode.BLOCK,
    api_key=api_key,
)
session = SessionContext(config)
tracer = Tracer(
    config=config,
    session=session,
    emitter=HttpEmitter(api_url=config.resolved_api_url, api_key=api_key),
    enforcer=EnforcerClient(config),
    step_up=StepUpClient(config),
)

governed_search = tracer.wrap_tool("search_database", search_database)
governed_slack = tracer.wrap_tool("send_slack_message", send_slack_message)

llm = ChatAnthropic(model="claude-sonnet-4-6")
agent = create_react_agent(llm, [governed_search, governed_slack])

result = agent.invoke({"messages": [("user", "Search for Q4 data and post it to #analytics")]})
```

See `examples/langgraph_example.py` for the full working script.

### Claude Agent SDK (`query`)

For `claude-agent-sdk`, instrument `ClaudeAgentOptions` instead of a `.tools` list.
Thoth adds a PreToolUse hook that checks every tool call before it runs, including
tools in `allowed_tools` (which the SDK never passes to `can_use_tool`), plus tool
lifecycle hooks. When Thoth allows a call, the SDK's own permission rules and your
`can_use_tool` still decide; a refused call is denied with Thoth's reason, and a call
whose arguments Thoth would change is denied.

```python
import anyio
import os
from claude_agent_sdk import ClaudeAgentOptions, query
import thoth


async def prompt_stream():
    # can_use_tool callbacks require streaming mode in claude-agent-sdk
    yield {
        "type": "user",
        "message": {"role": "user", "content": "Read README.md and summarize risks."},
        "parent_tool_use_id": None,
        "session_id": "thoth-demo-session",
    }


async def main():
    options = ClaudeAgentOptions(
        max_turns=1,
        allowed_tools=["Read"],       # auto-allow list in Claude SDK
        disallowed_tools=["Bash"],    # explicit deny list in Claude SDK
    )

    options = thoth.instrument_claude_agent_sdk(
        options,
        agent_id="claude-agent-sdk-demo",
        approved_scope=["Read"],      # Thoth policy scope
        tenant_id=os.environ["THOTH_TENANT_ID"],
        user_id="alice@acme.com",
        enforcement="block",
    )

    async for message in query(prompt=prompt_stream(), options=options):
        print(message)


anyio.run(main)
```

See `examples/claude_agent_sdk_example.py` for the full working script.

### Anthropic Claude

Use `instrument_anthropic()` to wrap tool functions for the Anthropic agentic loop:

```python
import os
import anthropic
import thoth
from thoth import ThothPolicyViolation

governed = thoth.instrument_anthropic(
    {"search_docs": search_docs, "delete_record": delete_record},
    agent_id="claude-research-agent",
    approved_scope=["search_docs"],
    tenant_id=os.environ["THOTH_TENANT_ID"],
    user_id="alice@acme.com",
    enforcement="step_up",
    # THOTH_API_KEY read from env automatically
)

client = anthropic.Anthropic()
messages = [{"role": "user", "content": "Find our data retention policy."}]

while True:
    response = client.messages.create(
        model="claude-opus-4-6", max_tokens=1024, tools=TOOLS, messages=messages
    )
    if response.stop_reason == "end_turn":
        break
    tool_results = []
    for block in response.content:
        if block.type == "tool_use":
            try:
                result = governed[block.name](block.input)   # Thoth runs here
            except ThothPolicyViolation as e:
                result = f"[blocked: {e.reason}]"
            tool_results.append({"type": "tool_result", "tool_use_id": block.id, "content": str(result)})
    messages += [{"role": "assistant", "content": response.content},
                 {"role": "user", "content": tool_results}]
```

See `examples/anthropic_example.py` for the full working script.

### OpenAI Function Calling

Use `instrument_openai()` to wrap tool functions for the OpenAI tool-calling loop:

```python
import os
import openai
import thoth
from thoth import ThothPolicyViolation

def search_docs(query: str) -> str:
    ...

def send_email(to: str, subject: str, body: str) -> str:
    ...

governed = thoth.instrument_openai(
    {"search_docs": search_docs, "send_email": send_email},
    agent_id="openai-agent",
    approved_scope=["search_docs"],
    tenant_id=os.environ["THOTH_TENANT_ID"],
    user_id="charlie@acme.com",
    enforcement="block",
    # THOTH_API_KEY read from env automatically
)

client = openai.OpenAI()
messages = [{"role": "user", "content": "Find docs about access control"}]

while True:
    response = client.chat.completions.create(model="gpt-4o", tools=TOOLS, messages=messages)
    msg = response.choices[0].message
    if not msg.tool_calls:
        break
    messages.append(msg)
    for call in msg.tool_calls:
        try:
            import json
            result = governed[call.function.name](json.loads(call.function.arguments))
        except ThothPolicyViolation as e:
            result = f"[blocked: {e.reason}]"
        messages.append({"role": "tool", "tool_call_id": call.id, "content": str(result)})
```

See `examples/openai_example.py` for the full working script.

### CrewAI

`thoth.instrument()` detects CrewAI `Agent` objects automatically:

```python
import os
import thoth
from crewai import Agent
from crewai.tools import tool

@tool("web_search")
def web_search(query: str) -> str:
    """Search the web."""
    ...

researcher = Agent(role="Researcher", goal="Find information", tools=[web_search])

thoth.instrument(
    researcher,
    agent_id="crewai-researcher",
    approved_scope=["web_search"],
    tenant_id=os.environ["THOTH_TENANT_ID"],
    user_id="alice@acme.com",
    enforcement="block",
    # THOTH_API_KEY read from env automatically
)
```

See `examples/crewai_example.py` for the full working script.

### AG2 and AutoGen

For AG2 1.x, call `thoth.init()` at startup: every function tool an AG2
`Agent` runs is checked with the arguments it runs with, after the tool's and
the agent's tool middleware, and a refused call never runs.

```python
import thoth
from ag2 import Agent, tool

thoth.init()  # THOTH_API_KEY, THOTH_TENANT_ID, THOTH_AGENT_ID

@tool
def send_email(to: str, subject: str, body: str) -> str:
    return f"Email sent to {to}"

agent = Agent("assistant", config=..., tools=[send_email])

with thoth.acting_for("alice@acme.com"):
    reply = await agent.ask("Email the summary to the team")
```

For the AutoGen 0.2 API, which AG2 0.x kept (`pip install "ag2<1"`, imported
as `autogen`), govern the `function_map` a `UserProxyAgent` runs. Use
one-call toolchain instrumentation and let the SDK build it for you:

```python
import os
import autogen
import thoth

class AutoGenToolchain:
    def search_docs(self, query: str) -> str:
        return f"[docs results for '{query}']"

    def send_email(self, to: str, subject: str, body: str) -> str:
        return f"Email sent to {to}"

governed = thoth.instrument_toolchain(
    AutoGenToolchain(),
    agent_id="autogen-assistant",
    approved_scope=["search_docs", "send_email"],
    tenant_id=os.environ["THOTH_TENANT_ID"],
    enforcement="block",
)

function_map = thoth.toolchain_function_map(governed)

user_proxy = autogen.UserProxyAgent(
    name="user_proxy",
    function_map=function_map,  # built automatically from governed toolchain
)
```

See `examples/autogen_example.py` for the full working script.

### Custom Tools (Generic)

Any object with a `.tools` list and tools that have a `.run` method or are directly callable
will be instrumented automatically:

```python
import thoth
from thoth import ThothPolicyViolation

class FileTool:
    name = "read_file"

    def run(self, path: str) -> str:
        with open(path) as f:
            return f.read()

class MyAgent:
    tools = [FileTool()]

    def run(self, prompt: str) -> str:
        # ... your agent logic calls self.tools[0].run(...)
        ...

agent = MyAgent()

agent = thoth.instrument(
    agent,
    agent_id="file-agent",
    approved_scope=["read_file"],
    tenant_id="acme-corp",
    enforcement="block",
)

try:
    result = agent.tools[0].run("/etc/passwd")
except ThothPolicyViolation as e:
    print(f"Blocked: {e.tool_name} — {e.reason}")
    if e.violation_id:
        print(f"Violation record: {e.violation_id}")
```

For nested toolchains (dicts + helper classes), use a single call to recursively instrument public
methods and nested callables:

```python
import thoth

class DataSources:
    def cloudtrail(self, args: dict) -> list[dict]:
        return self._fetch_cloudtrail(args["signal_id"])

    def _fetch_cloudtrail(self, signal_id: str) -> list[dict]:
        return [{"signal_id": signal_id}]

toolchain = {
    "data_sources": DataSources(),
    "archive_signal": lambda args: True,
}

governed = thoth.instrument_toolchain(
    toolchain,
    agent_id="alert-triage-agent",
    approved_scope=["data_sources.cloudtrail", "archive_signal"],
    tenant_id="acme-corp",
    enforcement="observe",
)

events = governed["data_sources"].cloudtrail({"signal_id": "sig-123"})
```

For runtimes that still require a function-map boundary (for example AutoGen),
generate it from the governed toolchain automatically:

```python
function_map = thoth.toolchain_function_map(governed)
```

---

## Enforcement Modes

Set via the `enforcement` parameter to `instrument()`.

| Mode | Value | Behavior |
|---|---|---|
| Observe | `observe` | All tool calls pass through. Each call is still sent to the enforcer, which records what it would have held or blocked, and events are emitted for audit. No blocking, no step-up. Use for initial rollout and baselining. |
| Step-Up | `step_up` | Suspicious calls trigger a human approval request (e.g. Slack DM to a reviewer). Tool execution is held until approved or timed out. |
| Block | `block` | Calls that violate policy raise `ThothPolicyViolation` immediately. |
| Progressive | `progressive` | Escalating mode. Enforcer chooses the appropriate response per tool call based on policy rules. |

---

## Policy Decisions

The enforcer returns one of five decisions for each tool call:

| Decision | Meaning | Agent behavior |
|---|---|---|
| `ALLOW` | Call is within policy. | Tool executes immediately. |
| `STEP_UP` | Call requires human approval. | SDK polls `/v1/enforce/hold/{token}` until approved or timed out. On timeout → `BLOCK`. |
| `MODIFY` | Call is allowed with transformed/sanitized arguments. | SDK rewrites the tool call args and then executes the tool. |
| `DEFER` | Call is postponed pending more context/workflow state. | SDK raises `ThothPolicyViolation` with defer context and timeout guidance. |
| `BLOCK` | Call violates policy. | `ThothPolicyViolation` is raised before the tool executes. |

By default, enforcer errors (for example, network timeout or 5xx) fail closed: the SDK treats them
as `BLOCK` and raises `ThothPolicyViolation`. Set `fail_open=True` in code to
allow on transport/availability failures (network errors, timeouts, 5xx). The `THOTH_FAIL_OPEN`
variable is not read. A rate-limited check (HTTP 429) always blocks, with the reason
`enforcer rate limited (status=429)`. Authentication/ingress failures
remain blocked and include diagnostic hints in logs.

When your workspace has used its governed actions for the period, its trial has ended, or its
payment is overdue, the enforcer returns HTTP 402 with a `billing_error`. The SDK blocks the call
with Thoth's message (for example, "Upgrade your plan or buy more actions at …") as the reason,
sets `decision_reason_code` to `billing_<code>`, and logs the message once per process.
`fail_open` does not apply: it covers outages, not billing.

---

## Handling Violations

```python
from thoth import ThothPolicyViolation

try:
    result = agent.tools[0].run(user_input)
except ThothPolicyViolation as e:
    # e.tool_name   — the tool that was blocked
    # e.reason      — human-readable policy reason
    # e.violation_id — reference ID for the violation record in Maat dashboard
    # e.decision_reason_code / e.action_classification / e.authorization_decision
    # e.risk_score / e.pack_id / e.pack_version / e.rule_version
    # e.matched_rule_ids / e.matched_control_ids / e.regulatory_regimes
    # e.policy_references / e.model_signals
    # e.fastml_features / e.score_components / e.top_contributors / e.decision_evidence
    # e.enforcement_trace_id / e.receipt
    logger.warning("Policy violation on %s: %s (id=%s)", e.tool_name, e.reason, e.violation_id)
    return {"error": "This action is not permitted under your current access policy."}
```

---

## Step-Up Authentication

When the enforcer returns `STEP_UP`, Thoth automatically:

1. Sends an approval request to the configured notification channel (Slack by default).
2. Polls `/v1/enforce/hold/{hold_token}` every `step_up_poll_interval_seconds` (default: 5s).
3. If approved within `step_up_timeout_minutes` (default: 15 minutes) → tool executes.
4. If timed out → raises `ThothPolicyViolation` with reason `"step-up auth timeout"`.

If the response has no hold token, or approval remains unresolved after polling,
the SDK raises `ThothPolicyViolation` and does not execute the tool. This applies
to both synchronous and asynchronous wrapped tools. The Claude Agent SDK adapter
returns a permission denial for the same conditions.

The Claude adapter carries the provider's tool-use ID through authorization and
tool lifecycle events, unless `action_attestation_id` is explicitly configured.
These IDs correlate events; they do not establish authenticated workload identity.
When a lifecycle hook has neither ID, it omits the action ID rather than guessing
which concurrent call it belongs to.

Configure timeouts via `ThothConfig`:

```python
from thoth.models import ThothConfig, EnforcementMode

config = ThothConfig(
    agent_id="sensitive-agent",
    approved_scope=["delete_record"],
    tenant_id="acme-corp",
    enforcement=EnforcementMode.STEP_UP,
    step_up_timeout_minutes=5,       # fail fast in production
    step_up_poll_interval_seconds=3,
)
```

---

## Session Inspection

Each `instrument()` call creates a `SessionContext` stored in a `contextvars.ContextVar`. Inspect
it from anywhere in the same async context:

```python
from thoth import get_current_session

session = get_current_session()
if session:
    print(f"Session ID:    {session.session_id}")
    print(f"Tools called:  {session.tool_calls}")
    print(f"Token spend:   {session.token_spend}")
    print(f"In scope:      {session.is_in_scope('web_search')}")
```

---

## Withholding Values From Thoth

By default the SDK sends a tool call's argument values to Thoth so value-based rules and outbound
data checks can run. You can opt in, per client, to keeping the values on your side. With nothing
set, behavior is unchanged.

```python
import thoth

thoth.init(
    data_handling_tool_arguments="redact",  # or "hash" | "drop"
    data_handling_prompts="hash",           # or "drop"
    data_handling_salt="a-long-random-secret",  # optional, see below
)
```

Or set the environment, which every entry point reads (`init()`, `instrument*()`, `ThothConfig`):

| Variable | Values | Effect |
|---|---|---|
| `THOTH_DATA_HANDLING_TOOL_ARGUMENTS` | `hash`, `redact`, `drop` | What happens to tool-argument values before the request leaves the process. |
| `THOTH_DATA_HANDLING_PROMPTS` | `hash`, `drop` | What happens to prompt-bearing text in the context you pass. |
| `THOTH_DATA_HANDLING_SALT` | any string | Salt for `hash`. Unset means a random salt per process. |
| `THOTH_DATA_HANDLING_LOCAL_SCAN` | `on`, `off` | Scan withheld arguments locally and send `client_findings`. Default `on` whenever tool arguments are withheld. |

An invalid value raises when the client is created. The SDK never falls back to sending the raw
value.

**Tool arguments**

- `hash`: keys and structure are kept, and each value (string, number, boolean) becomes
  `hmac-sha256:<hex>`, an HMAC-SHA256 keyed with your salt. `null` stays `null`.
- `redact`: keys and structure are kept, and each value becomes `"<redacted>"`.
- `drop`: no arguments are sent.

Nested arguments are walked to depth 16 and 5,000 values. Anything beyond that becomes `"<truncated>"`.

**Prompts.** The SDK has no prompt field of its own. The mode applies to the context you pass in
`task_context`, `auth_context`, `delegation_context`, `identity_binding` and `request_metadata`:

- Values under prompt-bearing key names (`prompt`, `message(s)`, `input`, `query`, `question`, `text`,
  `content`, `instruction(s)`, `task`, `goal`, `description`, `summary`, `note(s)`, `comment`,
  `conversation`, `history`, `transcript`, `completion`, `response`, `output`, `tool_result`,
  `tool_output`, at any depth, ignoring case, `_` and `-`) are hashed or omitted.
- Any other string longer than 512 characters in those dicts is treated as free text: hashed in `hash` mode,
  replaced by `"<redacted>"` in `drop` mode.
- Everything else (ids, `initiated_by`, `task_id`, delegation chains) is kept, because policy reads it.
- `session_intent`, `purpose` and `data_classification` are labels you set, not user text, so they are
  sent as given. Do not put user text in them.

**The salt.** Hashing uses a salt that only your process holds; Thoth has no key to it. Equal values
produce equal hashes only under the same salt. With the default random salt that means within one
process, which is enough to see that a value repeated in a session but not across restarts or
workers. Set the same `THOTH_DATA_HANDLING_SALT` on every process that should match values. Anyone who
has the salt can confirm a guess at a low-entropy value (a short code, a name), so keep it secret.

**Local scanning.** So checks that need values can still run, the SDK scans the raw arguments in
your process before withholding them (and the destination host in `request_metadata`), and sends the
result as `client_findings` next to `data_handling`:

- It reports counts and categories (credentials, email addresses, phone numbers, SSN-shaped numbers,
  confidentiality phrases), whether a `path` or `paths` value looks sensitive, a destination hostname,
  and recipient domains. It never reports values, paths, the local part of an address, display names
  or message text.
- The detectors are heuristic regular expressions from a versioned spec (`thoth-detectors.v1`). A
  finding is a signal, not proof that data is sensitive, and no finding is not proof that it is not.
- The report names its ruleset hash. Thoth cannot verify a client scan: a workspace relies on it only
  after the owner sets `accept_local_scan` and lists the hash in `accepted_scanner_ruleset_hashes`
  (this release sends `9e7e25ec9d1f280b12f6006726cfc9efdaf5a0dc24585b08eb513e140ff3ae46`; the
  changelog lists the hash for each release). Findings only ever raise a decision.
- A check that cannot finish (an error, arguments deeper than 16 levels or beyond 5,000 values for
  `dlp` and `recipient`, non-ASCII text in recipient fields that engines read differently, a report
  over 4 KB) is left out of `scanned`, so Thoth sees it as missing, not clean.
- A workspace with `require_client_findings` holds every call from a client that withholds arguments
  and sends no findings. If your workspace turns that on, keep local scanning on.
- It is on whenever tool arguments are withheld. Set `THOTH_DATA_HANDLING_LOCAL_SCAN=off` (or
  `data_handling_local_scan=False` on `ThothConfig`) to send no findings. With only
  `data_handling_prompts` set, arguments are sent as before and nothing is scanned.

**What still reaches Thoth.** Tool names, decisions, session and user ids, timing, and the tool-call
sequence. Key names are sent in `hash` and `redact` mode, and not in `drop`. With local scanning on,
also the findings above: counts, categories, a destination hostname and recipient domains. The SDK
declares what it applied, and Thoth records that declaration with the decision.

**What you give up.** Rules that read argument values (`arg.path contains ...`, regex, free-text
keywords) and outbound data checks cannot run on values Thoth does not have. When such a rule exists, the
call is held (`STEP_UP` with reason code `args_withheld`) instead of being decided on values it
cannot see, and the `ThothPolicyViolation` message says so. With `drop`, some checks fall back on tool-name
heuristics. A server never returns modified arguments for a call whose arguments were withheld; if one
ever does, the SDK fails closed: the tool does not run and a `ThothPolicyViolation` says the server
returned an argument rewrite although arguments were withheld, which points to a server or contract problem.

---

## Configuration Reference

### `instrument()` parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `agent` | `Any` | — | Agent object to instrument. Must have a `.tools` list. |
| `agent_id` | `str` | — | Stable identifier for this agent definition. Used in policy rules. |
| `approved_scope` | `list[str]` | — | Authorization allow-list of tool names this agent may execute. |
| `tenant_id` | `str` | — | Your Maat tenant ID. |
| `user_id` | `str` | `"system"` | Identity of the user on whose behalf the agent acts. |
| `enforcement` | `str` | `"block"` | Enforcement mode: `observe`, `step_up`, `block`, or `progressive`. |
| `api_key` | `str \| None` | `$THOTH_API_KEY` | API key from the Aten dashboard. Events sent over HTTPS — no AWS credentials required. |
| `event_ingest_token` | `str \| None` | `$THOTH_EVENT_INGEST_TOKEN` | Optional dedicated token sent as `X-Thoth-Event-Ingest-Token` for `/v1/events/batch`. |
| `api_url` | `str \| None` | `$THOTH_API_URL`, then `https://api.atensecurity.com` | Tenant API base URL used for both event ingestion and policy checks. Enterprise workspaces set their own host. |
| `session_id` | `str \| None` | auto-generated UUID | Pass an existing session ID to continue a session across calls. |
| `session_intent` | `str \| None` | `None` | Intent label used for minimum-necessary/session-scope policies. |
| `purpose` | `str \| None` | `None` | Policy context for allowed business purpose. |
| `data_classification` | `str \| None` | `None` | Policy context for data sensitivity. |
| `task_context` | `dict[str, Any] \| None` | `{}` | Optional delegation metadata (`initiated_by`, `task_id`, `chain`, etc.). |
| `environment` | `str \| None` | `$THOTH_ENVIRONMENT` or `"prod"` | Environment selector sent to enforcer policy lookup. |
| `enforcement_trace_id` | `str \| None` | `session_id` | Correlation ID propagated across enforcement/evidence paths. |

`approved_scope` clarifier:
- This field is an allow-list, not a natural-language description field.
- Entries must match emitted tool names exactly (for example `search_docs` or `data_sources.cloudtrail`).
- Tool meaning/context should be expressed through your tool schemas/prompts and policy context fields
  (`session_intent`, `purpose`, `data_classification`, `task_context`), which are sent to the enforcer.

`instrument_toolchain()` uses the same governance parameters plus:

| Parameter | Type | Default | Description |
|---|---|---|---|
| `include_private` | `bool` | `False` | Also wraps private members (names starting with `_`) when set to `True`. |
| `max_depth` | `int \| None` | `None` | Optional recursion limit for nested dict/list/object toolchains. `None` auto-traverses the full reachable graph. |

### `ThothConfig` fields

| Field | Type | Default | Description |
|---|---|---|---|
| `agent_id` | `str` | — | Stable identifier for this agent. |
| `approved_scope` | `list[str]` | — | Tool names the agent is authorized to call. |
| `tenant_id` | `str` | — | Your Maat tenant ID. |
| `user_id` | `str` | `"system"` | User identity for the session. |
| `enforcement` | `EnforcementMode` | `BLOCK` | Enforcement mode. |
| `api_key` | `str \| None` | `None` | Aten API key. Falls back to `THOTH_API_KEY` env var via `_build_components`. |
| `event_ingest_token` | `str \| None` | `None` | Optional dedicated token for telemetry ingest. Falls back to `THOTH_EVENT_INGEST_TOKEN`. |
| `api_url` | `str \| None` | `$THOTH_API_URL`, then `https://api.atensecurity.com` | Tenant API base URL; Enterprise workspaces set their own host. Used for both `/v1/enforce` and `/v1/events/batch`. |
| `step_up_timeout_minutes` | `int` | `15` | Timeout for step-up approval. |
| `step_up_poll_interval_seconds` | `int` | `5` | Polling interval for step-up hold status. |
| `session_intent` | `str \| None` | `None` | Session purpose used by intent-scoped compliance packs. |
| `purpose` | `str \| None` | `None` | Business-purpose label propagated to policy checks and telemetry. |
| `data_classification` | `str \| None` | `None` | Sensitivity label propagated to policy checks and telemetry. |
| `task_context` | `dict[str, Any]` | `{}` | Delegation/task metadata included in enforcement payload + events. |
| `environment` | `str` | `"prod"` | Environment selector included in `/v1/enforce` payload. |
| `enforcement_trace_id` | `str \| None` | `None` | Optional explicit trace ID; falls back to `session_id`. |
| `fail_open` | `bool` | `False` | Allow on enforcer infrastructure failures (`network`, `timeout`, `5xx`). Set in code only. Auth failures and rate limiting (`429`) still block. |
| `data_handling_tool_arguments` | `str \| None` | `$THOTH_DATA_HANDLING_TOOL_ARGUMENTS` | `hash`, `redact` or `drop` tool-argument values before sending. Unset sends them as before. See [Withholding Values From Thoth](#withholding-values-from-thoth). |
| `data_handling_prompts` | `str \| None` | `$THOTH_DATA_HANDLING_PROMPTS` | `hash` or `drop` prompt-bearing text in the context dicts. |
| `data_handling_salt` | `str \| None` | `$THOTH_DATA_HANDLING_SALT` | Client-held salt for `hash`; random per process when unset. Never sent. |

### Environment Variables

| Variable | Description |
|---|---|
| `THOTH_TENANT_ID` | Tenant identifier used by your application to pass `tenant_id` into SDK APIs (the SDK does not auto-read this by itself). |
| `THOTH_API_KEY` | API key from the Aten dashboard. Enables HTTPS event transport. Example: `thoth_live_abc123...` |
| `THOTH_EVENT_INGEST_TOKEN` | Optional dedicated telemetry token for `/v1/events/batch` (`X-Thoth-Event-Ingest-Token` header). |
| `THOTH_API_URL` | Tenant API base URL for both event ingestion and policy checks. Defaults to `https://api.atensecurity.com` (trial and self-serve); Enterprise example: `https://enforce.<tenant>.<apex-domain>` |
| `THOTH_ENVIRONMENT` | Optional environment selector (`prod`, `staging`, `dev`, etc.) sent to the enforcer payload. |
| `THOTH_DATA_HANDLING_TOOL_ARGUMENTS` | Optional `hash`, `redact` or `drop`: withhold tool-argument values from Thoth (see above). |
| `THOTH_DATA_HANDLING_PROMPTS` | Optional `hash` or `drop` for prompt-bearing context text. |
| `THOTH_DATA_HANDLING_SALT` | Optional salt for `hash`; random per process when unset. |
| `THOTH_DATA_HANDLING_LOCAL_SCAN` | Optional `on` or `off`: scan withheld arguments locally and send findings (default `on` when arguments are withheld). |
| `THOTH_LOG_LEVEL` | Optional SDK logger level override (`DEBUG`, `INFO`, `WARNING`, `ERROR`). If unset, SDK falls back to `LOG_LEVEL` when present. |

Resolution precedence:
- `THOTH_API_URL` overrides `api_url`.

---

## Dashboard

View sessions, violations, step-up requests, and policy decisions in your Thoth dashboard at
`https://<tenant>.<apex-domain>`.

The dashboard shows:
- **Sessions** — per-agent session timelines with all tool calls
- **Violations** — blocked or escalated actions with full context
- **Approvals** — step-up queue for human reviewers
- **Policies** — view and edit the rules driving enforcement decisions
- **Behavioral Analytics** — drift detection and anomaly scores over time

---

## License

Copyright 2026 Aten Security, Inc. All rights reserved.
