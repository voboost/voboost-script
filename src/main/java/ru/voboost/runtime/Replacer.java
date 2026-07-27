package ru.voboost.runtime;

/** One-shot full replacement: the original is NOT called. */
public interface Replacer {
    Object replace(Param p) throws Throwable;
}
