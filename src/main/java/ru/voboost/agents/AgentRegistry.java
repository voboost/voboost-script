package ru.voboost.agents;

import ru.voboost.runtime.Agent;

import java.util.HashMap;
import java.util.Map;

/**
 * MVP agent registry — explicit id -> class map. The final architecture uses
 * an annotation processor over @AgentInfo (ARCH 7.1), but for the two-agent
 * MVP a hand-written map is enough and avoids the processor toolchain.
 *
 * Add a new agent here: put(id, new AgentFactory()).
 */
public final class AgentRegistry {
    private AgentRegistry() {}

    @FunctionalInterface
    public interface AgentFactory { Agent create(); }

    private static final Map<String, AgentFactory> FACTORIES = new HashMap<>();
    static {
        FACTORIES.put("settings-menu", new AgentFactory() {
            public Agent create() { return new SettingsMenuAgent(); }
        });
        FACTORIES.put("pedestrian-warning", new AgentFactory() {
            public Agent create() { return new PedestrianWarningAgent(); }
        });
    }

    /** @return a fresh agent for id, or null if no agent is registered. */
    public static Agent create(String id) {
        AgentFactory f = FACTORIES.get(id);
        return f == null ? null : f.create();
    }
}
