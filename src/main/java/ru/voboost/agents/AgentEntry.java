package ru.voboost.agents;

import org.json.JSONArray;
import org.json.JSONObject;

import ru.voboost.runtime.Agent;
import ru.voboost.runtime.AgentContext;
import ru.voboost.runtime.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.util.HashMap;
import java.util.Map;

/**
 * Fixed C++ -> Java seam (implant calls this over JNI after LSPlant init).
 *
 * Contract (implant/include/agent_entry_seam.h):
 *   Class:  ru.voboost.agents.AgentEntry
 *   Method: public static void init(String configPath)
 *
 * Reads the per-process channel-B config file at {@code configPath}, parses
 * the agent registry, and starts every agent whose id appears in the config.
 * The config document shape (daemon plan.rs config_for_process):
 *   {"agents":[{"id":"<id>","config":{...}}...]}
 * Only enabled agents reach the file (the daemon filters inject.json), so
 * presence in the array == enabled. The agent gets its own config slice via
 * ctx.config(); it sees nothing about other agents.
 *
 * Defensive: any throw is caught by the implant (target keeps running), but
 * each agent.start() is also wrapped here so one failing agent does not stop
 * the others (per-feature isolation, ARCH 7.1).
 */
public final class AgentEntry {
    private static final String TAG = "voboost-agent";

    /** The fixed seam the implant resolves and calls. */
    public static void init(String configPath) {
        try {
            doInit(configPath);
        } catch (Throwable t) {
            // Last-resort guard; the implant also catches, but log first.
            Log.e(TAG, "AgentEntry.init failed: " + t);
        }
    }

    private static void doInit(String configPath) throws Exception {
        if (configPath == null || configPath.isEmpty()) {
            Log.e(TAG, "configPath is empty");
            return;
        }
        File f = new File(configPath);
        if (!f.exists()) {
            Log.e(TAG, "config file missing: " + configPath);
            return;
        }
        String raw = readFile(f);
        JSONObject doc = new JSONObject(raw);
        JSONArray agents = doc.optJSONArray("agents");
        if (agents == null) {
            Log.i(TAG, "no agents in config");
            return;
        }
        Map<String, AgentContext> started = new HashMap<>();
        for (int i = 0; i < agents.length(); i++) {
            JSONObject entry = agents.getJSONObject(i);
            String id = entry.optString("id", "");
            if (id.isEmpty()) continue;
            Object configObj = entry.opt("config");
            JSONObject configJson = configObj instanceof JSONObject ? (JSONObject) configObj : new JSONObject();
            AgentContext ctx = AgentContext.create(id, configJson);
            Agent agent = AgentRegistry.create(id);
            if (agent == null) {
                Log.w(TAG, "no agent registered for id=" + id);
                continue;
            }
            try {
                agent.start(ctx);
                started.put(id, ctx);
                Log.i(TAG, "started agent " + id);
            } catch (Throwable t) {
                Log.e(TAG, "agent " + id + " start failed: " + t);
            }
        }
        // Hold started contexts so stop() can be called on process death.
        // MVP: no live-update (ConfigWatcher/inotify deferred), so no
        // onConfigChanged wiring here.
        Started.set(started);
    }

    /** Read a file fully as UTF-8. Classic stream I/O (no NIO, safer under ptrace-dlopen). */
    private static String readFile(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), "UTF-8");
        }
    }
}

