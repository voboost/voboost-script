package ru.voboost.runtime;

import org.json.JSONObject;

/**
 * Per-agent config slice. The daemon (plan.rs config_for_process) writes
 * `{"agents":[{"id","config":{...}}]}`; each agent receives only its own
 * `config` object. There are no shared process settings (logLevel/language)
 * in the channel-B document in the current daemon — processSetting returns
 * "" (reserved for when the daemon adds them).
 */
public final class Config {
    private static final String TAG = "voboost-config";
    private final JSONObject cfg;
    private final boolean enabled;

    public Config(JSONObject cfg, boolean enabled) {
        this.cfg = cfg != null ? cfg : new JSONObject();
        this.enabled = enabled;
    }

    /** An agent in the channel-B file is enabled by presence (daemon filters). */
    public boolean enabled() { return enabled; }

    /** Per-agent parameter, or null if absent. */
    @SuppressWarnings("unchecked")
    public <T> T get(String key, Class<T> type) {
        if (!cfg.has(key)) return null;
        try {
            Object v = cfg.get(key);
            if (v == null || type.isInstance(v)) return (T) v;
            // Coerce string<->primitive loosely.
            if (type == String.class) return (T) String.valueOf(v);
            if (type == Integer.class) return (T) Integer.valueOf(String.valueOf(v));
            if (type == Boolean.class) return (T) Boolean.valueOf(String.valueOf(v));
            return (T) v;
        } catch (Throwable t) {
            Log.e(TAG, "get " + key + " failed: " + t);
            return null;
        }
    }

    /** Shared process setting (logLevel, language). "" until the daemon ships them. */
    public String processSetting(String key) {
        return ""; // not in channel-B doc currently (see class javadoc)
    }

    public String raw() {
        return cfg.toString();
    }
}
