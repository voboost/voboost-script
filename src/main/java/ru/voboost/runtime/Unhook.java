package ru.voboost.runtime;

/** Handle to remove a hook. Idempotent. */
public interface Unhook {
    void unhook();
}
