package ru.voboost.runtime;

/**
 * Agent lifecycle. The runtime calls {@link #start} once per agent when the
 * process is injected; {@link #stop} is idempotent and the runtime auto-calls
 * it to tear down anything created through {@link AgentContext} (hooks,
 * scheduled tasks). {@link #onConfigChanged} is a live-update hook (deferred
 * in MVP — no-op).
 */
public interface Agent {
    /** Put up hooks / start background cycles. Throws are caught per-agent. */
    void start(AgentContext ctx) throws Throwable;

    /** Live-update without re-injection. No-op in MVP (ConfigWatcher deferred). */
    default void onConfigChanged(Config cfg) {}

    /** Idempotent teardown. The runtime auto-removes ctx-created state. */
    default void stop() {}
}
