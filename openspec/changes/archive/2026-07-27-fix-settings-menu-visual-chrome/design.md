## Context

`add-java-agent-runtime` already fixed the zero-height defect (missing
`LayoutParams`/content view). Real-hardware review surfaced that the same
"incomplete clone" root cause has a second, related symptom: a plain
transparent row at default elevation looks and animates differently from
its siblings, which carry a real background/elevation/state-list-animator.

## Goals / Non-Goals

**Goals:**
- Clone enough of the source row's visual chrome that the inserted row is
  indistinguishable from a real one in both static appearance and how it
  participates in the list's own focus/selection animations.

**Non-Goals:**
- Not cloning the icon (still deferred — a separate, larger task requiring
  either a generic vector asset or reflectively cloning an `ImageView` and
  its drawable, tracked separately).
- Not building a generic "deep view clone" utility — this stays scoped to
  the specific attributes observed to matter (background, foreground,
  elevation, state-list-animator, label text style).

## Decisions

- **Clone drawables via `ConstantState.newDrawable()`, never by reference.**
  Reusing the same `Drawable` instance across two `View`s means the second
  `setState(...)` call mutates the shared instance, so both rows would
  flicker/desync during selection animations — worse than the original
  symptom, not better.
- **Find the label via a first-`TextView`-in-subtree walk**, not a fixed
  child index or id — the source row's internal structure (icon + label,
  ordering) isn't part of any contract this agent depends on; walking for
  the first `TextView` is resilient to layout details changing.

## Risks / Trade-offs

- [Risk] `ConstantState` can be `null` for some drawable types (rare, but
  possible for certain programmatically-built drawables) — falls back to
  the source reference in that case, re-introducing the shared-instance
  risk for that edge case only. → Mitigation: acceptable fallback, not the
  common case for a system-drawn button's background/foreground.
