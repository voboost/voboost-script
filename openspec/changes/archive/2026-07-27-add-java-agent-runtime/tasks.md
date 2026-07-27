## 1. Classloader fix

- [x] 1.1 `Hooker.targetClassLoader()`: one hop to the parent instead of a
  walk to the root.
- [x] 1.2 `Reflect.targetClassLoader()`: same fix, same reasoning.
- [x] 1.3 Verify on real hardware: `hooker.method("com.qinggan.app.
  vehiclesetting.CarSettingActivity", "onCreate", ...)` resolves and hooks
  without `ClassNotFoundException` (previously failed even though `dumpsys
  package` confirmed the class exists).

## 2. Original-invocation fix

- [x] 2.1 `HookCallback.invoke()`: use `args[0]` as receiver and `args[1..]`
  as the method arguments when running the original via `backup.invoke(...)`.
- [x] 2.2 `HookCallback.ParamImpl.invokeOriginal(...)`: same fix, same
  LSPlant-raw argument convention.
- [x] 2.3 Verify on real hardware: hooking `CarSettingActivity.onCreate`
  with an `after()` callback no longer crashes the target with
  `NullPointerException: null receiver`.

## 3. SettingsMenuAgent visibility fix

- [x] 3.1 Copy the source button's `LayoutParams` onto the cloned button
  (not just padding).
- [x] 3.2 Add a text label as content (icon cloning deferred, documented in
  the class comment).
- [x] 3.3 Discover and target the real items container: `menuContainer` is
  a single-child scroll wrapper (`OverScrollView`); the actual row list is
  its one child (a `LinearLayout`) — insert into that, not into
  `menuContainer` directly (addView on the scroll wrapper is a silent
  no-op).
- [x] 3.4 Verify on real hardware (screenshot + tap): the "Voboost" row is
  visible in the vehicle settings menu, positioned before "Settings", and
  tapping it launches `ru.voboost.MainActivity`
  (`mResumedActivity: ru.voboost/.MainActivity` confirmed via `dumpsys
  activity activities`).

## 4. Build hygiene found along the way

- [x] 4.1 No new build issues from this change (the injector/daemon build
  hygiene issues from the same session are tracked in `voboost-inject`'s
  `fix-injector-config-path-delivery` change, not here).

## 5. Spec sync

- [x] 5.1 Write `agent-runtime` capability spec (lifecycle, `AgentEntry`
  orchestration, channel-B format, `AgentRegistry`).
- [x] 5.2 Write `hooker-facade` capability spec (classloader contract,
  original-invocation contract, cloned-UI-visibility contract).

## 6. Follow-up (explicitly out of scope for this change)

- [ ] 6.1 Re-verify `pedestrian-warning` end-to-end once the real app
  enables `vehicle-pedestrian-warning` (currently defaults to `original`,
  i.e. disabled) — the real app's `PlanProducer` overwrote the manual test
  `inject.json` used during this session's hardware verification.
- [ ] 6.2 Full icon/BoldTextView cloning for `SettingsMenuAgent` (visual
  parity with the system button; currently a plain text label).
- [ ] 6.3 Move `AgentRegistry` to `@AgentInfo` annotation-processor
  generation (tracked, not part of this MVP).
