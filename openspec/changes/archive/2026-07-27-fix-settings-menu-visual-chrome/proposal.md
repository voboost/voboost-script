## Why

Real-hardware review of the working `settings-menu` row (after
`add-java-agent-runtime` landed) found two visual defects, both traced to
the same root cause: the clone only copied `LayoutParams` and padding, not
the source row's background/foreground/elevation/state-list-animator or its
label's text style. Symptoms observed on `f0506h_for_arm64`:

1. The "Voboost" label rendered much smaller/plainer than "Settings"
   (hardcoded 16sp white, not matched to the source row's actual label).
2. Navigating focus to the menu item directly above "Voboost" clipped that
   item's selection/focus animation against our row instead of animating
   cleanly behind it — consistent with our row being a plain transparent
   `View` at the default elevation while sibling rows carry a real
   background/elevation/state-list-animator that the list's focus animation
   assumes every row has.

## What Changes

- Clone the source row's `background`/`foreground` (via each drawable's
  `ConstantState.newDrawable()`, not by reference, so the two rows' visual
  states never interfere with each other), `elevation`, and
  `stateListAnimator` onto our row.
- Style the label by copying the source row's own label's text size, color,
  typeface, and gravity (found via a first-`TextView`-in-subtree walk)
  instead of a hardcoded 16sp/white.

## Capabilities

### New Capabilities
(none)

### Modified Capabilities
- `hooker-facade`: extend "Cloned UI elements need real LayoutParams and
  content" to also require background/foreground/elevation cloning, not
  only LayoutParams and a content view — the zero-height defect that
  original requirement guards against turned out to be one symptom of a
  broader "clone is visually incomplete" class of bug.

## Impact

- `src/main/java/ru/voboost/agents/SettingsMenuAgent.java`: `copyChrome(...)`
  and `copyLabelStyle(...)`.
- No API change to `Agent`/`AgentContext`/`Hooker` — purely internal to this
  one agent's UI-cloning helper methods.
- Not independently re-verified against the specific "focus-navigate to the
  item above" animation on hardware (no rotary/dpad input path available
  through `adb`) — verified instead that click-through to
  `ru.voboost.MainActivity` still works and no exception is logged from the
  new cloning code. The fix addresses the same root cause (incomplete
  clone) already confirmed for the label-size symptom; the animation
  symptom's independent confirmation is a follow-up when rotary/dpad
  hardware access is available.
