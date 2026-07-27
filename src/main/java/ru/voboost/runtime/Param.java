package ru.voboost.runtime;

/**
 * Parameter bundle passed to MethodHook.before/after. args[0] is `this` for
 * non-static (LSPlant convention); args[1..] are the method arguments.
 */
public interface Param {
    /** The receiver (`this`) for non-static, null for static. */
    Object thiz();

    /** Full argument array: [this?, arg0, arg1, ...] (LSPlant raw). */
    Object[] args();

    /** The i-th method argument (0-based, excludes `this`). */
    @SuppressWarnings("unchecked")
    default <T> T arg(int i) {
        Object[] a = args();
        // LSPlant: args[0] == this for non-static; method args start at 1.
        int idx = (thiz() != null) ? (i + 1) : i;
        return (T) a[idx];
    }

    /** Current result (valid in after()); set in before() to short-circuit. */
    Object result();
    void setResult(Object r);

    /** Current throwable (set in before() to throw instead of running original). */
    Throwable throwable();
    void setThrowable(Throwable t);

    /** Invoke the original (backup) method. Usable from before() to run it. */
    Object invokeOriginal(Object... args) throws Throwable;
}
