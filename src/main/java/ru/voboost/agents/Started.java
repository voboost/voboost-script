package ru.voboost.agents;

import ru.voboost.runtime.AgentContext;

import java.util.Map;

/**
 * Holds contexts of started agents for teardown. MVP: no live-update, so this
 * only exists so stop() can be wired later (process death / live-disable).
 */
public final class Started {
    private static volatile Map<String, AgentContext> started;

    private Started() {}

    public static void set(Map<String, AgentContext> m) { started = m; }
    public static Map<String, AgentContext> get() { return started; }
}
