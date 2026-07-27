package ru.voboost.runtime;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * Reflection facade replacing Frida's Java.use / getFieldValue / setFieldValue.
 * All methods catch and return null/propagate nothing rather than throw, so a
 * missing member in a stub (or a different ROM) does not crash the agent.
 *
 * use(className) resolves in the target app's classloader (same walk as Hooker).
 */
public final class Reflect {
    private static final String TAG = "voboost-reflect";

    /** Class.forName in the target app's classloader. */
    public Class<?> use(String className) {
        try {
            ClassLoader cl = targetClassLoader();
            return Class.forName(className, false, cl);
        } catch (Throwable t) {
            Log.e(TAG, "use(" + className + ") failed: " + t);
            return null;
        }
    }

    /** Get a field value (setAccessible + get). */
    @SuppressWarnings("unchecked")
    public <T> T getField(Object obj, String name) {
        try {
            Field f = findField(obj.getClass(), name);
            f.setAccessible(true);
            return (T) f.get(obj);
        } catch (Throwable t) {
            Log.e(TAG, "getField(" + name + ") failed: " + t);
            return null;
        }
    }

    /** Set a field value. */
    public void setField(Object obj, String name, Object value) {
        try {
            Field f = findField(obj.getClass(), name);
            f.setAccessible(true);
            f.set(obj, value);
        } catch (Throwable t) {
            Log.e(TAG, "setField(" + name + ") failed: " + t);
        }
    }

    /** Get a static field value. */
    @SuppressWarnings("unchecked")
    public <T> T getStaticField(Class<?> cls, String name) {
        try {
            Field f = findField(cls, name);
            f.setAccessible(true);
            return (T) f.get(null);
        } catch (Throwable t) {
            Log.e(TAG, "getStaticField(" + name + ") failed: " + t);
            return null;
        }
    }

    /** Reflective instance-method call. */
    public Object call(Object obj, String name, Object... args) {
        try {
            Method m = findMethod(obj.getClass(), name, args);
            m.setAccessible(true);
            return m.invoke(obj, args);
        } catch (Throwable t) {
            Log.e(TAG, "call(" + name + ") failed: " + t);
            return null;
        }
    }

    /** New instance via the matching constructor. */
    public Object newInstance(String className, Object... args) {
        try {
            Class<?> cls = use(className);
            for (Constructor<?> c : cls.getDeclaredConstructors()) {
                if (matchTypes(c.getParameterTypes(), args)) {
                    c.setAccessible(true);
                    return c.newInstance(args);
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "newInstance(" + className + ") failed: " + t);
        }
        return null;
    }

    private static Field findField(Class<?> cls, String name) throws NoSuchFieldException {
        while (cls != null) {
            try { return cls.getDeclaredField(name); }
            catch (NoSuchFieldException ignored) { cls = cls.getSuperclass(); }
        }
        throw new NoSuchFieldException(name);
    }

    private static Method findMethod(Class<?> cls, String name, Object[] args) throws NoSuchMethodException {
        while (cls != null) {
            for (Method m : cls.getDeclaredMethods()) {
                if (m.getName().equals(name) && matchTypes(m.getParameterTypes(), args)) return m;
            }
            cls = cls.getSuperclass();
        }
        throw new NoSuchMethodException(name);
    }

    private static boolean matchTypes(Class<?>[] pts, Object[] args) {
        if (pts.length != (args == null ? 0 : args.length)) return false;
        for (int i = 0; i < pts.length; i++) {
            Object a = args[i];
            if (a == null) continue;
            Class<?> unwrapped = primitiveWrap(pts[i]);
            if (!unwrapped.isInstance(a)) return false;
        }
        return true;
    }

    private static Class<?> primitiveWrap(Class<?> p) {
        if (p == int.class) return Integer.class;
        if (p == long.class) return Long.class;
        if (p == boolean.class) return Boolean.class;
        if (p == double.class) return Double.class;
        if (p == float.class) return Float.class;
        if (p == short.class) return Short.class;
        if (p == byte.class) return Byte.class;
        if (p == char.class) return Character.class;
        return p;
    }

    private static ClassLoader targetClassLoader() {
        // The implant loaded us via InMemoryDexClassLoader(dex, parent=app
        // loader) — one step up reaches the app's real PathClassLoader.
        // Walking further would reach the boot classloader, which has no
        // app classes at all.
        ClassLoader cl = Reflect.class.getClassLoader();
        ClassLoader parent = cl != null ? cl.getParent() : null;
        return parent != null ? parent : ClassLoader.getSystemClassLoader();
    }
}
