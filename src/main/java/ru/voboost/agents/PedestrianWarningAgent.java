package ru.voboost.agents;

import ru.voboost.runtime.Agent;
import ru.voboost.runtime.AgentContext;
import ru.voboost.runtime.Log;
import ru.voboost.runtime.Reflect;
import ru.voboost.runtime.Scheduler;

/**
 * pedestrian-warning: disables the low-speed pedestrian warning sound (AVAS).
 * The system periodically resets the state, so this is a loop (retry-state),
 * not a one-shot hook. Port of agents/low-speed-sound-mod.js.
 *
 * Logic: CanBusManager.getInstance() -> getVehicleState(HUM_VSP_FUNCTION_SW) ->
 * if already DISABLE(1) -> stop; else setVehicleState(HUM_VSP_FUNCTION_SW, 1).
 * Retries until the state sticks (max 10, 800ms) — mirrors the JS agent.
 *
 * Binary agent: presence in the channel-B config means enabled (the daemon
 * filters inject.json on vehicle-pedestrian-warning == "off"). Config slice is
 * not consulted (no per-agent params).
 */
public final class PedestrianWarningAgent implements Agent {
    private static final String TAG = "voboost-pedestrian";
    private static final String PROCESS = "com.qinggan.systemservice";

    private static final int LOW_SPEED_SOUND_DISABLE = 1;
    private static final int VEHICLE_STATE_INVALID = -1;
    private static final int MAX_ATTEMPTS = 10;
    private static final long RETRY_DELAY_MS = 800;

    private Scheduler.Task task;

    @Override
    public void start(AgentContext ctx) {
        Log.i(TAG, "starting");
        Reflect r = ctx.reflect();
        Scheduler scheduler = ctx.scheduler();

        task = scheduler.retry(
            new Scheduler.RetryPolicy(MAX_ATTEMPTS, RETRY_DELAY_MS),
            new Scheduler.RetryStep() {
                public Scheduler.Decision step() throws Throwable {
                    Class<?> canBusManagerCls = r.use("com.qinggan.canbus.CanBusManager");
                    Class<?> vehicleStateCls = r.use("com.qinggan.canbus.VehicleState");
                    if (canBusManagerCls == null || vehicleStateCls == null) {
                        Log.d(TAG, "CanBusManager/VehicleState not available yet");
                        return Scheduler.Decision.RETRY;
                    }
                    Object mgr = r.call(canBusManagerCls, "getInstance");
                    if (mgr == null) {
                        Log.d(TAG, "CanBusManager.getInstance() == null");
                        return Scheduler.Decision.RETRY;
                    }
                    Integer humVsp = r.getStaticField(vehicleStateCls, "HUM_VSP_FUNCTION_SW");
                    if (humVsp == null) {
                        Log.d(TAG, "HUM_VSP_FUNCTION_SW missing");
                        return Scheduler.Decision.RETRY;
                    }
                    Integer current = (Integer) r.call(mgr, "getVehicleState", humVsp);
                    if (current != null && current == LOW_SPEED_SOUND_DISABLE) {
                        Log.i(TAG, "already disabled, stop");
                        return Scheduler.Decision.STOP;
                    }
                    Object resObj = r.call(mgr, "setVehicleState", humVsp, LOW_SPEED_SOUND_DISABLE);
                    int res = (resObj instanceof Number) ? ((Number) resObj).intValue() : VEHICLE_STATE_INVALID;
                    if (res == VEHICLE_STATE_INVALID) {
                        Log.d(TAG, "setVehicleState invalid, retry");
                        return Scheduler.Decision.RETRY;
                    }
                    Log.i(TAG, "disabled, stop");
                    return Scheduler.Decision.STOP;
                }
            }
        );
        Log.i(TAG, "started");
    }

    @Override
    public void stop() {
        if (task != null) task.cancel();
        Log.i(TAG, "stopped");
    }
}
