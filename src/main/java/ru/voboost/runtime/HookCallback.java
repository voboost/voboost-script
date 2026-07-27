package ru.voboost.runtime;

import java.lang.reflect.Method;

/**
 * Internal: the LSPlant hooker_object. LSPlant calls
 * {@link #invoke(Object[])} instead of the target method; this orchestrates
 * the user's MethodHook before/after around the original (backup method).
 *
 * args layout (LSPlant): args[0] == this for non-static (null for static),
 * args[1..] are the method arguments. We expose a {@link ParamImpl} to the
 * user's before/after that adjusts arg indices and supplies invokeOriginal.
 */
public final class HookCallback {
    private static final String TAG = "voboost-hooker";

    private final MethodHook hook;
    private Method backup;        // the backup method from lsplant::Hook
    private Object targetThis;    // captured per invocation
    private Object[] rawArgs;     // captured per invocation

    /** Package-private ctor for the Hooker facade. */
    HookCallback(MethodHook hook) { this.hook = hook; }

    /** LSPlant requires the backup to run the original; set after nativeHook. */
    public void setBackup(Method backup) { this.backup = backup; }

    /** The callback LSPlant invokes. Signature MUST be Object(Object[]). */
    public Object invoke(Object[] args) throws Throwable {
        targetThis = (args != null && args.length > 0) ? args[0] : null;
        rawArgs = args;
        ParamImpl p = new ParamImpl();

        // before: may short-circuit via setResult/setThrowable.
        try {
            hook.before(p);
        } catch (Throwable t) {
            Log.e(TAG, "before threw: " + t);
            throw t;
        }
        if (p.shortCircuited) {
            // before set a result or throwable; skip the original.
            if (p.pendingThrowable != null) throw p.pendingThrowable;
            return p.pendingResult;
        }

        // run the original via the backup method. LSPlant args: [this?, arg0,
        // arg1, ...] — an instance method's backup must be invoked with the
        // real receiver (args[0]), not null, or reflection throws
        // "null receiver" (Method.invoke on a non-static method requires it).
        Object result;
        try {
            result = (backup != null) ? backup.invoke(targetThis, methodArgs(rawArgs)) : null;
        } catch (java.lang.reflect.InvocationTargetException ite) {
            throw ite.getCause() != null ? ite.getCause() : ite;
        }
        p.resultValue = result;

        // after: may observe/modify the result.
        try {
            hook.after(p);
        } catch (Throwable t) {
            Log.e(TAG, "after threw: " + t);
            throw t;
        }
        return p.resultValue;
    }

    /** Param implementation bound to the current invocation. */
    private final class ParamImpl implements Param {
        boolean shortCircuited = false;
        Object pendingResult = null;
        Throwable pendingThrowable = null;
        Object resultValue = null;

        public Object thiz() { return targetThis; }
        public Object[] args() { return rawArgs; }
        public Object result() { return resultValue; }
        public void setResult(Object r) {
            shortCircuited = true;
            pendingResult = r;
            pendingThrowable = null;
        }
        public Throwable throwable() { return pendingThrowable; }
        public void setThrowable(Throwable t) {
            shortCircuited = true;
            pendingThrowable = t;
            pendingResult = null;
        }
        public Object invokeOriginal(Object... args) throws Throwable {
            if (backup == null) return null;
            try {
                // Same LSPlant-raw convention as args(): args[0] == this for
                // non-static (null for static), args[1..] are method args.
                Object receiver = (args != null && args.length > 0) ? args[0] : null;
                return backup.invoke(receiver, methodArgs(args));
            } catch (java.lang.reflect.InvocationTargetException ite) {
                throw ite.getCause() != null ? ite.getCause() : ite;
            }
        }
    }

    /** Strip the leading `this` slot (if any), returning just the method args. */
    private static Object[] methodArgs(Object[] rawArgs) {
        if (rawArgs == null || rawArgs.length <= 1) return new Object[0];
        return java.util.Arrays.copyOfRange(rawArgs, 1, rawArgs.length);
    }
}
