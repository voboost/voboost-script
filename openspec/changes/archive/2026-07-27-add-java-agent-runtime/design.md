## Context

This is the frida-to-ptrace migration's replacement agent runtime: pure JS
Frida agents → a Java/DEX bundle loaded by the `voboost-inject` implant via
`InMemoryDexClassLoader`, entered through the fixed seam
`ru.voboost.agents.AgentEntry.init(String configPath)` (see `voboost-inject`'s
`agent-entry-seam` spec, which owns that boundary). Everything on this side
of the seam — the `Agent` lifecycle, hooking, config, reflection — is this
repo's concern.

Real LSPlant hooking only became exercisable once actual target processes
(not a stub) were available, which is why the classloader and receiver bugs
below were invisible until hardware verification: the emulator's stub
fixtures either lacked the target class entirely (a different, earlier
failure mode) or the code path was never reached with a real instance
method.

## Goals / Non-Goals

**Goals:**
- Make the classloader and original-method-invocation contracts SHALL
  requirements with regression-guarding negative scenarios, since both bugs
  were silent (no compile error, no test failure — only a runtime
  `ClassNotFoundException` / crash on a real target).
- Capture the two verified agents' actual behavior as scenarios.

**Non-Goals:**
- Not specifying `Scheduler`/`Log`/`Config` in depth in this change — they
  are simple, currently un-buggy facades; a future change can spec them when
  they need spec-driven changes of their own.
- Not moving `AgentRegistry` to annotation-processor generation — the MVP's
  explicit `Map<String, AgentFactory>` is intentional and stays until a
  future change (already flagged in ARCH.ru.md as the intended end-state).
- Not re-verifying `pedestrian-warning` end-to-end in this change — its
  target (`CanBusManager`) requires the real app's config plan to enable it,
  which happened only after this change's hardware session ended (the real
  app overwrote the manual test plan). Tracked as a follow-up.

## Decisions

- **Classloader: one step to the parent, not a walk to the root.** The
  implant constructs `InMemoryDexClassLoader(dexBytes, appLoader)` — our
  own classloader's PARENT is already the target app's real
  `PathClassLoader`. `Hooker`/`Reflect` need exactly that one classloader
  (parent-first delegation then finds any real app class); walking further
  reaches the boot classloader, which by design has no app classes. Fixed
  both call sites (`Hooker.targetClassLoader()`, `Reflect.targetClassLoader()`)
  identically rather than extracting a shared helper — the MVP explicitly
  avoids lambdas/shared-helper class churn for a two-line fix duplicated
  in two small, otherwise-independent facades (see the Makefile note: javac
  against the Android stub `bootclasspath` cannot resolve
  `LambdaMetafactory`, so keeping these as plain static methods, not a
  functional-interface-based shared utility, avoids a repeat of that build
  trap).
- **HookCallback: slice LSPlant's raw args, use the real receiver.**
  `args[0]` is the receiver (`this` for non-static, `null` for static) per
  LSPlant's own convention (already documented in this file's comments, just
  not honored in the invoke calls). Fixed both the automatic
  "run the original after `before()`" path and the explicit
  `Param.invokeOriginal(...)` path to consistently use `args[0]` as receiver
  and `args[1..]` as the method's actual arguments.
- **SettingsMenuAgent: clone LayoutParams + add a content view.** A
  `RelativeLayout` with no `LayoutParams` and no children measures to zero
  height under `wrap_content`-style parents (the real menu's `LinearLayout`).
  Copying the source button's `LayoutParams` (via each concrete subclass's
  copy constructor, matching whatever the parent — `LinearLayout` here —
  expects) and adding a plain `TextView` label is the minimal fix; full
  icon/BoldTextView cloning remains deferred (documented in the class
  comment) as a follow-up visual-parity task, not a functional blocker.

## Risks / Trade-offs

- [Risk] The classloader fix assumes the implant always constructs
  `InMemoryDexClassLoader` with the app loader as the DIRECT parent (one
  hop). If implant.cpp's construction ever changes (e.g. an intermediate
  classloader is inserted), this contract silently breaks again with the
  same symptom. → Mitigation: this change adds an explicit SHALL requirement
  + scenario documenting the one-hop contract, so a future implant change
  touching that construction is expected to check this spec.
- [Risk] `pedestrian-warning` is unverified after this change (see
  Non-Goals). → Mitigation: explicitly called out as a follow-up rather than
  silently left unmentioned; not blocking this change's own scope (the
  classloader/receiver fixes it depends on are agent-agnostic and already
  proven via `settings-menu`).
