package ru.voboost.runtime;

/**
 * Agent log facade. Backed by android.util.Log so lines surface in
 * `adb logcat` under the agent's tag for in-car verification. All methods
 * are no-ops on failure (never let logging crash an agent).
 */
public final class Log {
    private Log() {}

    public static void i(String tag, String msg) {
        try { android.util.Log.i(tag, msg); } catch (Throwable ignored) {}
    }
    public static void w(String tag, String msg) {
        try { android.util.Log.w(tag, msg); } catch (Throwable ignored) {}
    }
    public static void e(String tag, String msg) {
        try { android.util.Log.e(tag, msg); } catch (Throwable ignored) {}
    }
    public static void e(String tag, String msg, Throwable t) {
        try { android.util.Log.e(tag, msg, t); } catch (Throwable ignored) {}
    }
    public static void d(String tag, String msg) {
        try { android.util.Log.d(tag, msg); } catch (Throwable ignored) {}
    }
}
