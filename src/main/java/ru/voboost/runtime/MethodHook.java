package ru.voboost.runtime;

/**
 * User hook for before/after semantics. Override before() to read/short-circuit
 * the original (setResult/setThrowable to skip it), after() to observe/modify
 * the result after the original ran.
 *
 * Semantics (Xposed / LSPlant): setResult or setThrowable in before() SKIP the
 * original; otherwise the original runs, then after(). invokeOriginal calls the
 * backup method regardless (use from within before() to run it explicitly).
 */
public abstract class MethodHook {
    protected void before(Param p) throws Throwable {}
    protected void after(Param p) throws Throwable {}
}
