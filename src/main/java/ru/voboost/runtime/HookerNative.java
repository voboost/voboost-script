package ru.voboost.runtime;

import java.lang.reflect.Method;

/**
 * Native bridge to LSPlant, registered by libimplant.so (RegisterNatives in
 * implant_init, after lsplant::Init). The Java Hooker facade calls these.
 *
 * LSPlant::Hook(env, target_method, hooker_object, callback_method): the
 * callback_method is a method ON the hooker_object with signature
 * `public Object callback(Object[] args)` (args[0] == this for non-static).
 * nativeHook returns the backup method (invoke it by reflection to call the
 * original), or null on failure.
 */
public final class HookerNative {
    private HookerNative() {}

    /**
     * Hook targetMethod so calls route to hookerObject.callbackMethod.
     *
     * @param targetMethod   the method to hook (java.lang.reflect.Member)
     * @param hookerObject   the instance whose callback is invoked instead
     * @param callbackMethod the method on hookerObject: Object(Object[])
     * @return the backup Method (call by reflection for the original), or null
     */
    public static native Method nativeHook(Object targetMethod, Object hookerObject, Method callbackMethod);

    /** Unhook a previously hooked targetMethod. True on success. */
    public static native boolean nativeUnhook(Object targetMethod);
}
