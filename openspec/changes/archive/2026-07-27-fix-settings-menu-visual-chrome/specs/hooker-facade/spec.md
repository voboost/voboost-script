## MODIFIED Requirements

### Requirement: Cloned UI elements need real LayoutParams and content
When an agent clones an existing view (e.g. a menu row) to insert a new one
alongside it, the agent SHALL copy the source view's `LayoutParams` (not
only padding) onto the clone, and the clone SHALL have at least one content
view (e.g. a text label) — an empty view with no `LayoutParams` measures to
zero height under a `wrap_content`-style parent and is invisible even though
it is correctly attached and reports `isShown() == true`. The agent SHALL
also clone the source view's `background`, `foreground`, `elevation`, and
`stateListAnimator`, and its label's text size/color/typeface/gravity — a
clone with correct size but no chrome renders as a plain transparent
rectangle that looks visually flat and can clip against a neighboring row's
own selection/focus animation (which assumes every row in the list carries
a real background at the same elevation). Background/foreground drawables
SHALL be cloned via their `ConstantState.newDrawable()`, not reused by
reference, so the source and clone rows' visual states (pressed/focused/
selected) never interfere with each other.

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

#### Scenario: Cloned row matches sibling chrome
- **WHEN** an agent clones a menu row's background, foreground, elevation,
  and state-list-animator alongside its `LayoutParams`
- **THEN** the clone visually matches its siblings and participates
  correctly in the list's own focus/selection animations instead of a
  neighboring row's animation clipping against it

#### Scenario: Shared drawable reference desyncs two rows (negative)
- **WHEN** a cloned view's background/foreground is set to the SAME
  `Drawable` instance as the source row (by reference, not via
  `ConstantState.newDrawable()`) — a regression of this requirement
- **THEN** a state change (pressed/focused/selected) on either row mutates
  the shared instance, visually desyncing or flickering both rows
