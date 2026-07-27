## ADDED Requirements

### Requirement: Target classloader is one hop from the agent's own loader
`Hooker`/`Reflect` SHALL resolve the target app's classloader as exactly one
step up from their own class's classloader (`SomeClass.class.getClassLoader()
.getParent()`), because the implant constructs
`InMemoryDexClassLoader(dexBytes, appLoader)` with the target app's real
classloader as the DIRECT parent. They SHALL NOT walk further up the parent
chain — the classloader above the app loader is the boot classloader, which
has no application classes, so any class lookup through it fails with
`ClassNotFoundException` regardless of whether the class actually exists in
the target app.

#### Scenario: A real app class resolves through the target classloader
- **WHEN** `hooker.method(appClassName, methodName, ...)` or
  `reflect.use(appClassName)` is called for a class that is genuinely
  declared in the target app's APK
- **THEN** it resolves successfully via the one-hop parent classloader,
  independent of whether any instance of that class has been created yet

#### Scenario: Walking to the boot classloader fails even for real classes (negative)
- **WHEN** classloader resolution walks past the app loader to the boot
  classloader (a regression of this requirement)
- **THEN** `Class.forName` for any application-declared class throws
  `ClassNotFoundException`, even though `dumpsys package` confirms the class
  exists — this is the exact, previously-shipped bug this requirement guards
  against

### Requirement: Original-method invocation uses the real receiver
`HookCallback` SHALL invoke the hooked method's original (backup)
implementation with the real receiver for instance methods and `null` only
for static methods, following LSPlant's own argument convention: `args[0]`
is the receiver (`this` for non-static, `null` for static), `args[1..]` are
the method's actual parameters. This applies both to the automatic
"run the original between `before()` and `after()`" path and to
`Param.invokeOriginal(...)` called explicitly from a hook.

#### Scenario: Hooking an instance method runs the original without crashing
- **WHEN** an agent hooks a non-static method (e.g. an Activity's `onCreate`)
  with an `after()` callback and does not short-circuit via `setResult`
- **THEN** the original method runs with the real target instance as
  receiver and the target process does not crash

#### Scenario: Invoking an instance method's backup with a null receiver crashes (negative)
- **WHEN** the backup method (an instance method) is invoked with `null` as
  the receiver (a regression of this requirement)
- **THEN** `Method.invoke` throws `NullPointerException: null receiver`,
  which propagates as an uncaught exception in the target process — this is
  the exact, previously-shipped bug this requirement guards against

### Requirement: Cloned UI elements need real LayoutParams and content
When an agent clones an existing view (e.g. a menu row) to insert a new one
alongside it, the agent SHALL copy the source view's `LayoutParams` (not
only padding) onto the clone, and the clone SHALL have at least one content
view (e.g. a text label) — an empty view with no `LayoutParams` measures to
zero height under a `wrap_content`-style parent and is invisible even though
it is correctly attached and reports `isShown() == true`.

#### Scenario: Cloned row is visible
- **WHEN** an agent clones a menu row into a `LinearLayout` of similar rows
- **THEN** the clone SHALL have the source row's `LayoutParams` and a
  content view, so it renders at a non-zero height matching its siblings

#### Scenario: A clone with only copied padding is invisible (negative)
- **WHEN** a cloned view has copied padding but no `LayoutParams` and no
  content view (a regression of this requirement)
- **THEN** it is correctly attached to the parent (child count increases,
  `getParent()` is non-null, `isShown()` is true) but renders at height 0 —
  present in the view tree, invisible on screen
