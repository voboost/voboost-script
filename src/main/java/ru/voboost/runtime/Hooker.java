package ru.voboost.runtime;

import java.lang.reflect.Member;
import java.lang.reflect.Method;

/**
 * LSPlant facade. Resolves methods on the target app's classes and hooks
 * them with before/after semantics (Xposed-style). Backed by {@link HookerNative}
 * (native -> lsplant::Hook/UnHook in libimplant.so).
 *
 * Member is java.lang.reflect.Member (Method or Constructor); LSPlant hooks
 * both, so we don't narrow to Method.
 */
public final class Hooker {
    private static final String TAG = "voboost-hooker";

    /** No-op Unhook returned when a hook target is missing or fails. */
    private static final Unhook NOOP = new Unhook() {
        public void unhook() {}
    };

    /**
     * Resolve a method on a class in the target app's classloader.
     * @param className fully-qualified, e.g. "com.qinggan.app.vehiclesetting.CarSettingActivity"
     * @param name       method name, e.g. "onCreate"
     * @param paramTypes parameter type names (e.g. "android.os.Bundle"); empty for no-args
     */
    public Member method(String className, String name, Object... paramTypes) {
        try {
            ClassLoader cl = targetClassLoader();
            Class<?> cls = Class.forName(className, false, cl);
            int n = paramTypes == null ? 0 : paramTypes.length;
            Class<?>[] pts = new Class<?>[n];
            for (int i = 0; i < n; i++) {
                Object t = paramTypes[i];
                if (t instanceof Class) pts[i] = (Class<?>) t;
                else pts[i] = Class.forName(String.valueOf(t), false, cl);
            }
            try {
                return cls.getDeclaredMethod(name, pts);
            } catch (NoSuchMethodException e) {
                return cls.getMethod(name, pts);
            }
        } catch (Throwable t) {
            Log.e(TAG, "method(" + className + "#" + name + ") resolve failed: " + t);
            return null;
        }
    }

    /**
     * Hook target with before/after. The original runs unless before() short-circuits.
     */
    public Unhook hook(Member target, MethodHook cb) {
        if (target == null) return NOOP;
        try {
            HookCallback hookObj = new HookCallback(cb);
            Method callbackMethod = HookCallback.class.getMethod("invoke", Object[].class);
            Method backup = HookerNative.nativeHook(target, hookObj, callbackMethod);
            hookObj.setBackup(backup);
            Log.i(TAG, "hooked " + target);
            return new Unhook() {
                public void unhook() {
                    try { HookerNative.nativeUnhook(target); }
                    catch (Throwable t) { Log.e(TAG, "unhook: " + t); }
                }
            };
        } catch (Throwable t) {
            Log.e(TAG, "hook(" + target + ") failed: " + t);
            return NOOP;
        }
    }

    /** Sugar: replace the method entirely (original NOT called). */
    public Unhook replace(Member target, Replacer r) {
        if (target == null) return NOOP;
        MethodHook cb = new MethodHook() {
            @Override protected void before(Param p) throws Throwable {
                p.setResult(r.replace(p));
            }
        };
        return hook(target, cb);
    }

    /** Resolve the classloader of the target app (the one we were injected into). */
    private static ClassLoader targetClassLoader() {
        // The implant loaded us via InMemoryDexClassLoader(parent=app loader);
        // our own classloader's parent IS the app loader — one step up, not
        // a walk to the root (which would land on the boot classloader,
        // which has no app classes at all).
        ClassLoader cl = Hooker.class.getClassLoader();
        ClassLoader parent = cl != null ? cl.getParent() : null;
        return parent != null ? parent : ClassLoader.getSystemClassLoader();
    }
}
