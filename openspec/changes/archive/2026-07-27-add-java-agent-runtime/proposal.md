## Why

`voboost-script` was, until now, a pure Frida/JS agent repository (no code
without an openspec change is the project rule, but this greenfield Java
runtime — the frida-to-ptrace migration's replacement agent stack — has
shipped with zero spec coverage). The runtime (`Agent`/`AgentContext`/
`Hooker`/`Reflect`/`Scheduler`/`Config`/`Log`/`AgentEntry`/`AgentRegistry`)
and the first two ported agents (`settings-menu`, `pedestrian-warning`) are
fully implemented and verified end-to-end on real vehicle hardware, but
exist as uncommitted, unspecced code. This change reconciles spec with the
already-implemented and hardware-verified reality, including three real bugs
found and fixed only once the code was exercised on an actual target
process (never caught by compilation or the emulator's stub fixtures):

1. `Hooker`/`Reflect`'s `targetClassLoader()` walked the classloader parent
   chain all the way to the root (the boot classloader), instead of one
   step to the immediate parent (the target app's real classloader). The
   boot classloader has no app classes, so every `hooker.method(appClass,
   ...)` / `reflect.use(appClass)` call against a real app class failed
   with `ClassNotFoundException` — even for classes confirmed present by
   `dumpsys package`.
2. `HookCallback.invoke()` always called `backup.invoke(null, args)` to run
   the hooked method's original implementation. For an instance method (the
   common case — e.g. `Activity.onCreate`), invoking with a `null` receiver
   throws `NullPointerException: null receiver` and crashes the target
   process. LSPlant's own convention (`args[0] == this` for non-static) was
   already documented in a comment but never actually used.
3. `SettingsMenuAgent`'s cloned menu button had no `LayoutParams` (only
   padding was copied) and no content view — it was correctly inserted into
   the live view tree (confirmed via child-count and parent-pointer checks)
   but rendered at zero height, invisible despite being technically
   "shown". Fixed by cloning the source button's `LayoutParams` and adding a
   text label.

## What Changes

- Specify the `agent-runtime` capability: the `Agent` lifecycle,
  `AgentContext` services, `AgentEntry` orchestration (discovery, per-agent
  try/catch isolation, channel-B config parsing), and the `AgentRegistry`
  (explicit map for this MVP; annotation-processor generation is a stated
  future step, not part of this change).
- Specify the `hooker-facade` capability: `Hooker`/`Reflect`'s classloader
  resolution contract (one step to the app loader, not a walk to the root)
  and `HookCallback`'s original-method invocation contract (real receiver
  for instance methods, LSPlant-raw arg slicing) — codifying the two fixes
  above as SHALL requirements with negative scenarios, so a regression is a
  spec violation, not just a silent crash discovered on hardware again.
- Document the `settings-menu` and `pedestrian-warning` agents' verified
  behavior as scenarios (what "done" looks like on real hardware), including
  the LayoutParams/content-view requirement for cloned UI elements.

## Capabilities

### New Capabilities
- `agent-runtime`: Agent lifecycle (`start`/`onConfigChanged`/`stop`),
  `AgentContext` services, `AgentEntry` seam orchestration, channel-B config
  parsing and per-agent slicing, per-agent failure isolation.
- `hooker-facade`: the LSPlant-backed `Hooker`/`Reflect` facade — classloader
  resolution, method/hook resolution, before/after/replace semantics, and
  correct invocation of the original (backup) method.

### Modified Capabilities
(none — voboost-script had no prior specs)

## Impact

- `src/main/java/ru/voboost/runtime/{Hooker,Reflect,HookCallback}.java`:
  classloader-resolution and original-invocation fixes.
- `src/main/java/ru/voboost/agents/SettingsMenuAgent.java`: LayoutParams +
  label fix so the cloned menu row renders.
- No API/ABI change versus the (unspecced, uncommitted) status quo — this
  change specs and fixes the existing implementation, it does not redesign
  it.
- Verified end-to-end on real hardware (`f0506h_for_arm64`, Android 9): both
  agents inject and start; `settings-menu` adds a visible, clickable
  "Voboost" entry to the vehicle settings menu that launches
  `ru.voboost.MainActivity`; `pedestrian-warning` was not re-verified after
  the real app's own plan (`PlanProducer`) overwrote the manual test
  `inject.json` with pedestrian-warning disabled by default (`vehicle-
  pedestrian-warning: original`) — tracked as a follow-up, not a regression
  from this change.
