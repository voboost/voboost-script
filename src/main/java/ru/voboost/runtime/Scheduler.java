package ru.voboost.runtime;

import android.os.Handler;
import android.os.Looper;

/**
 * Background cycles/retries for loop-agents (pedestrian-warning). Replaces the
 * setTimeout-recursion pattern from the Frida agents. Tasks are cooperative:
 * they run on a worker thread and check a per-task cancelled flag.
 *
 * MVP: runOnMainThread posts to the main Looper via a fresh Handler. submit
 * runs a one-shot on a worker thread. retry runs step() until STOP or the
 * attempt budget is spent.
 */
public final class Scheduler {
    private static final String TAG = "voboost-scheduler";

    /** Retry decision returned by a RetryStep. */
    public enum Decision { RETRY, STOP }

    @FunctionalInterface
    public interface RetryStep { Decision step() throws Throwable; }

    public static final class RetryPolicy {
        public final int maxAttempts;
        public final long delayMs;
        public RetryPolicy(int maxAttempts, long delayMs) {
            this.maxAttempts = maxAttempts;
            this.delayMs = delayMs;
        }
    }

    public interface Task {
        /** Signal the task to stop. Idempotent. */
        void cancel();
    }

    /** Run step() with retries until STOP or the budget is spent. */
    public Task retry(final RetryPolicy policy, final RetryStep step) {
        final boolean[] cancelled = {false};
        Thread t = new Thread(new Runnable() {
            public void run() {
                int attempt = 0;
                while (!cancelled[0] && attempt < policy.maxAttempts) {
                    attempt++;
                    try {
                        if (step.step() == Decision.STOP) return;
                    } catch (Throwable tr) {
                        Log.e(TAG, "retry step threw: " + tr);
                        return;
                    }
                    try { Thread.sleep(policy.delayMs); }
                    catch (InterruptedException ie) { return; }
                }
            }
        }, "voboost-retry");
        t.setDaemon(true);
        t.start();
        final Thread ft = t;
        return new Task() {
            public void cancel() { cancelled[0] = true; ft.interrupt(); }
        };
    }

    /** Run a one-shot on a worker thread. */
    public Task submit(final Runnable r) {
        final boolean[] cancelled = {false};
        Thread t = new Thread(new Runnable() {
            public void run() {
                if (!cancelled[0]) {
                    try { r.run(); } catch (Throwable tr) { Log.e(TAG, "submit threw: " + tr); }
                }
            }
        }, "voboost-submit");
        t.setDaemon(true);
        t.start();
        return new Task() {
            public void cancel() { cancelled[0] = true; }
        };
    }

    /** Run on the app's main thread. */
    public void runOnMainThread(Runnable r) {
        try {
            new Handler(Looper.getMainLooper()).post(r);
        } catch (Throwable t) {
            Log.e(TAG, "runOnMainThread failed: " + t);
        }
    }
}
