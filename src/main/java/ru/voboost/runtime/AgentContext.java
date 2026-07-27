package ru.voboost.runtime;

import org.json.JSONObject;

/**
 * Per-agent runtime services. Created by AgentEntry for each started agent
 * from its config slice. Everything the agent creates through the context
 * (hooks, scheduled tasks) is tracked for auto-teardown on stop().
 *
 * MVP scope: hooker (LSPlant facade), scheduler (retry), reflect, config, log.
 * targetClassLoader/androidContext are resolved lazily (the app classloader
 * at the time of the hook call; the app Context via ActivityThread).
 */
public final class AgentContext {
    private static final String TAG = "voboost-ctx";

    private final String agentId;
    private final Config config;
    private final Hooker hooker;
    private final Scheduler scheduler;
    private final Reflect reflect;

    private AgentContext(String agentId, Config config, Hooker hooker,
                         Scheduler scheduler, Reflect reflect) {
        this.agentId = agentId;
        this.config = config;
        this.hooker = hooker;
        this.scheduler = scheduler;
        this.reflect = reflect;
    }

    /** Build a context from the agent's config slice (channel-B entry). */
    public static AgentContext create(String agentId, JSONObject configJson) {
        Config config = new Config(configJson, true);
        return new AgentContext(agentId, config, new Hooker(), new Scheduler(), new Reflect());
    }

    public String agentId() { return agentId; }
    public Config config() { return config; }
    public Hooker hooker() { return hooker; }
    public Scheduler scheduler() { return scheduler; }
    public Reflect reflect() { return reflect; }
}
