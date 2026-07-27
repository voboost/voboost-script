## 1. Implementation

- [x] 1.1 `copyChrome(...)`: clone background/foreground via
  `ConstantState.newDrawable().mutate()`, copy elevation and
  stateListAnimator.
- [x] 1.2 `copyLabelStyle(...)`: find the first `TextView` in the source
  row's subtree and copy its text size/color/typeface/gravity onto our
  label; fall back to sane defaults if none found.

## 2. Gate

- [x] 2.1 `make agents` builds without errors.
- [x] 2.2 Verified on real hardware: no exception logged from the new
  cloning code; tapping the row still launches `ru.voboost.MainActivity`.
- [ ] 2.3 Independently re-verify the specific "focus-navigate to the item
  above" animation-clipping symptom is gone — not done in this change (no
  rotary/dpad input path available through `adb`); tracked as a follow-up.

## 3. Spec sync

- [x] 3.1 Extend `hooker-facade`'s "Cloned UI elements need real
  LayoutParams and content" requirement to cover chrome cloning.
