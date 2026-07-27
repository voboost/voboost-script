# agent-runtime Specification

## Purpose
TBD - created by archiving change add-java-agent-runtime. Update Purpose after archive.
## Requirements
### Requirement: Agent lifecycle
Every agent SHALL implement `start(AgentContext)` (required),
`onConfigChanged(Config)` (default no-op), and `stop()` (default no-op).
`start()` SHALL perform all of the agent's setup (hooks, scheduled retries)
and SHALL be idempotent to call at most once per injection; `stop()` SHALL
undo everything `start()` did (unhook, cancel scheduled work, remove any
inserted UI) and SHALL be safe to call even if the target activity/view is
already gone.

#### Scenario: Agent starts and registers its effects
- **WHEN** `AgentEntry.init` starts an enabled agent
- **THEN** the agent's `start(ctx)` runs in its own try/catch (per
  `AgentEntry` orchestration) and either sets up its hooks/retry loop or logs
  a specific failure reason without throwing out of `start()`

#### Scenario: stop() is best-effort against a gone target
- **WHEN** `stop()` runs after the hooked activity/view has already been
  destroyed
- **THEN** it SHALL NOT throw — cleanup of already-gone UI is a no-op,
  wrapped in its own try/catch per inserted element

### Requirement: AgentEntry orchestration and per-agent failure isolation
`ru.voboost.agents.AgentEntry.init(String configPath)` SHALL: read and parse
the channel-B config file at `configPath`; determine the current process
from the process's own `cmdline` (not from the config file name, which may be
renamed); filter `AgentRegistry`'s known agents to those whose channel-B
entry is present (presence in the `agents` array means enabled — there is no
separate `enabled` field in the channel-B format, see "Channel-B config
format"); and call each matching agent's `start()` inside its own try/catch,
so one agent's failure SHALL NOT prevent any other agent in the same process
from starting.

#### Scenario: One agent's crash does not affect another
- **WHEN** two agents are enabled for the same process and one throws
  during `start()`
- **THEN** `AgentEntry` logs that agent's failure and still calls `start()`
  on the other enabled agent

#### Scenario: Process identity from cmdline, not the config file name
- **WHEN** `AgentEntry.init` determines which agents apply to the current
  process
- **THEN** it reads the process name from the process's own `cmdline`, not
  from any assumption about `configPath`'s file name

### Requirement: Channel-B config format and per-agent slicing
The daemon delivers a per-process JSON file of the form
`{"agents":[{"id","config":{...}}]}` — only currently-enabled agents are
listed (there is no `enabled:false` entry for a disabled agent; absence IS
disabled), and there is no top-level `logLevel`/`language` field in this
format. `AgentEntry` SHALL slice this into a per-agent `Config` (via
`Config.enabled()` returning true for any agent present in the array,
`Config.get(key, type)` reading that agent's `config` object) and SHALL pass
each agent only its own slice, never the whole file.

#### Scenario: Agent config is opaque and agent-scoped
- **WHEN** an agent calls `ctx.config().get("someKey", String.class)`
- **THEN** it reads from that agent's own `config` object in the channel-B
  file, never another agent's or a process-wide field

#### Scenario: Absence means disabled
- **WHEN** an agent's id is not present in the channel-B `agents` array
- **THEN** `AgentEntry` does not start it — there is no explicit
  `enabled:false` entry to check

### Requirement: AgentRegistry is an explicit map (MVP)
For this MVP, `AgentRegistry` SHALL be an explicit, hand-written
`Map<String, AgentFactory>` (no annotation-processor / classpath-scanning
discovery). Adding, removing, or renaming an agent SHALL require editing
this map directly. Annotation-processor generation (matching the
`@AgentInfo`-driven design referenced in the architecture) is an intended
future replacement, not part of this change.

#### Scenario: New agent requires a registry edit
- **WHEN** a new agent class is added to the codebase
- **THEN** it SHALL be registered by adding an entry to `AgentRegistry`'s
  explicit map before `AgentEntry` will ever start it

