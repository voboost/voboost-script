package ru.voboost.agents;

import ru.voboost.runtime.Agent;
import ru.voboost.runtime.AgentContext;
import ru.voboost.runtime.Hooker;
import ru.voboost.runtime.Log;
import ru.voboost.runtime.MethodHook;
import ru.voboost.runtime.Param;
import ru.voboost.runtime.Reflect;
import ru.voboost.runtime.Unhook;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * settings-menu: adds a "Voboost" item to the vehicle settings menu; the item
 * launches {@code ru.voboost.MainActivity} on click. Port of
 * agents/voboost-to-menu-mod.js. Hook agent (event-driven, after onCreate).
 *
 * Mechanics:
 * - hook CarSettingActivity.onCreate with an after-callback (the original has
 *   built the menu UI);
 * - clone the system settings button (mainMenuItemSystemSetting) — its
 *   LayoutParams and padding — into a new RelativeLayout row with a plain
 *   text label (icon cloning deferred);
 * - insert the clone before the system button in the real items LinearLayout
 *   (menuContainer itself is a single-child scroll wrapper around it);
 * - click -> ActivityAnimUtils.startActivityByAnim(context, intent) with an
 *   explicit component (ru.voboost / ru.voboost.MainActivity) and
 *   FLAG_ACTIVITY_NEW_TASK (the target classloader cannot resolve our classes,
 *   so we build the intent from strings, not Class.forName).
 *
 * Defensive: every UI step is wrapped so a stub ROM (or a different layout)
 * degrades to a no-op rather than crashing the target. The agent holds inserted
 * buttons in a WeakHashMap (keyed by the activity) for stop()-driven removal.
 */
public final class SettingsMenuAgent implements Agent {
    private static final String TAG = "voboost-settings-menu";

    private static final String CAR_SETTING_ACTIVITY = "com.qinggan.app.vehiclesetting.CarSettingActivity";
    private static final String ACTIVITY_ANIM_UTILS = "com.pateo.material.anim.ActivityAnimUtils";
    private static final String BOLD_TEXT_VIEW = "com.pateo.material.widgets.BoldTextView";
    private static final String TARGET_PACKAGE = "ru.voboost";
    private static final String TARGET_ACTIVITY = "ru.voboost.MainActivity";
    private static final String MENU_TITLE = "Voboost";
    private static final int FLAG_ACTIVITY_NEW_TASK = 0x10000000;

    private Unhook unhook;
    private AgentContext ctx;
    private final Map<Object, Object> inserted = new WeakHashMap<>(); // activity -> button

    @Override
    public void start(AgentContext ctx) {
        this.ctx = ctx;
        Log.i(TAG, "starting");
        Hooker hooker = ctx.hooker();
        Object onCreate = hooker.method(CAR_SETTING_ACTIVITY, "onCreate", "android.os.Bundle");
        if (onCreate == null) {
            Log.e(TAG, "CarSettingActivity.onCreate not found");
            return;
        }
        unhook = hooker.hook((Method) onCreate, new MethodHook() {
            @Override
            protected void after(Param p) {
                try {
                    Object activity = p.thiz();
                    if (activity == null) return;
                    Object btn = createMenuItem(ctx, activity);
                    if (btn != null) inserted.put(activity, btn);
                } catch (Throwable t) {
                    Log.e(TAG, "createMenuItem failed: " + t, t);
                }
            }
        });
        Log.i(TAG, "started");
    }

    /** Clone the system settings button and insert a "Voboost" item before it. */
    private Object createMenuItem(AgentContext ctx, Object activity) throws Throwable {
        Reflect r = ctx.reflect();
        Object binding = r.getField(activity, "carSettingBinding");
        if (binding == null) { Log.e(TAG, "carSettingBinding missing"); return null; }
        Object menuContainer = r.getField(binding, "menuContainer");
        if (menuContainer == null) { Log.e(TAG, "menuContainer missing"); return null; }
        // menuContainer (OverScrollView) is a scroll-type container with
        // exactly one child: the real LinearLayout holding the menu item
        // rows. addView on the scroll container itself is a silent no-op
        // (single-child semantics) — operate on that inner layout instead.
        Object itemsLayout = menuContainer;
        Object mcChild0 = r.call(menuContainer, "getChildAt", 0);
        if (mcChild0 != null) itemsLayout = mcChild0;
        Object systemButton = r.getField(binding, "mainMenuItemSystemSetting");
        if (systemButton == null) { Log.e(TAG, "mainMenuItemSystemSetting missing"); return null; }

        // Resolve the classes lazily; on a stub they may be absent.
        Class<?> viewCls = r.use("android.view.View");
        Class<?> viewGroupCls = r.use("android.view.ViewGroup");
        Class<?> relativeLayoutCls = r.use("android.widget.RelativeLayout");
        if (viewCls == null || viewGroupCls == null || relativeLayoutCls == null) {
            Log.e(TAG, "View classes unavailable (stub/ROM differs)");
            return null;
        }

        // Custom click listener: launches our activity.
        Object clickListener = makeClickListener(r, activity);

        // Build the button. We construct a RelativeLayout, copy padding and
        // layout params from the system button, add a localized text label,
        // and set the click listener.
        Object content = r.use("android.app.ActivityThread") == null
            ? activity
            : callAppContext(r, activity);
        Object button = r.newInstance("android.widget.RelativeLayout", content);
        if (button == null) { Log.e(TAG, "RelativeLayout creation failed"); return null; }

        // Copy padding from the source button (best-effort).
        copyPadding(r, systemButton, button);
        // Copy LayoutParams (width/height/margins) so the clone takes the same
        // space as a real menu row instead of collapsing to zero height —
        // systemButton and our button are both android.widget.RelativeLayout
        // (standard SDK class), so a direct View cast is safe here.
        copyLayoutParams(systemButton, button);
        // Copy background/foreground/elevation so the row looks and animates
        // like a real menu item instead of a plain transparent rectangle.
        copyChrome(systemButton, button);
        // Add a visible label — without any child content the row renders at
        // height 0 even with correct LayoutParams (wrap_content has nothing to
        // wrap).
        addLabel(r, content, button, systemButton);
        // Set click listener.
        callVoid(r, button, "setOnClickListener", clickListener);

        // Insert before the system button in the real items layout (best-effort).
        insertBeforeSystem(r, itemsLayout, button, systemButton);
        return button;
    }

    /** Copy the source view's LayoutParams onto the destination view, so the
     * clone occupies the same row height/width as a real menu item instead of
     * collapsing to zero size. Both views are plain android.widget.RelativeLayout
     * (standard SDK class), so a direct cast is safe without Reflect. */
    private void copyLayoutParams(Object src, Object dst) {
        try {
            android.view.View srcView = (android.view.View) src;
            android.view.View dstView = (android.view.View) dst;
            android.view.ViewGroup.LayoutParams lp = srcView.getLayoutParams();
            if (lp != null) {
                // Clone via the params' own copy constructor so the type
                // matches what the parent (itemsLayout) expects.
                dstView.setLayoutParams(cloneLayoutParams(lp));
            }
        } catch (Throwable t) {
            Log.e(TAG, "copyLayoutParams failed: " + t, t);
        }
    }

    private android.view.ViewGroup.LayoutParams cloneLayoutParams(android.view.ViewGroup.LayoutParams lp) {
        if (lp instanceof android.widget.LinearLayout.LayoutParams) {
            return new android.widget.LinearLayout.LayoutParams((android.widget.LinearLayout.LayoutParams) lp);
        }
        if (lp instanceof android.view.ViewGroup.MarginLayoutParams) {
            return new android.view.ViewGroup.MarginLayoutParams((android.view.ViewGroup.MarginLayoutParams) lp);
        }
        return new android.view.ViewGroup.LayoutParams(lp);
    }

    /** Copy the source row's background/foreground/elevation/stateListAnimator
     * onto the clone. Without this the clone is plain-transparent, which not
     * only looks visually flat but also lets a neighboring row's selection/
     * focus animation (drawn assuming every row in the list has an opaque
     * background at the same elevation) clip against or show through our row
     * instead of animating cleanly behind it. Drawables are cloned via their
     * ConstantState (not reused by reference) so the two rows' visual states
     * never interfere with each other. */
    private void copyChrome(Object src, Object dst) {
        try {
            android.view.View srcView = (android.view.View) src;
            android.view.View dstView = (android.view.View) dst;
            android.graphics.drawable.Drawable bg = srcView.getBackground();
            if (bg != null) {
                android.graphics.drawable.Drawable.ConstantState cs = bg.getConstantState();
                dstView.setBackground(cs != null ? cs.newDrawable().mutate() : bg);
            }
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.M) {
                android.graphics.drawable.Drawable fg = srcView.getForeground();
                if (fg != null) {
                    android.graphics.drawable.Drawable.ConstantState cs = fg.getConstantState();
                    dstView.setForeground(cs != null ? cs.newDrawable().mutate() : fg);
                }
            }
            dstView.setElevation(srcView.getElevation());
            dstView.setStateListAnimator(srcView.getStateListAnimator());
            dstView.setClickable(true);
            dstView.setFocusable(true);
        } catch (Throwable t) {
            Log.e(TAG, "copyChrome failed: " + t, t);
        }
    }

    /** Add a centered text label with the menu title, styled to match the
     * source row's own label as closely as reflection allows (size/color) —
     * full BoldTextView/icon cloning is deferred, see class doc. */
    private void addLabel(Reflect r, Object content, Object button, Object systemButton) {
        try {
            android.widget.TextView label = new android.widget.TextView((android.content.Context) content);
            label.setText(MENU_TITLE);
            copyLabelStyle(systemButton, label);
            android.widget.RelativeLayout.LayoutParams lp = new android.widget.RelativeLayout.LayoutParams(
                android.widget.RelativeLayout.LayoutParams.WRAP_CONTENT,
                android.widget.RelativeLayout.LayoutParams.WRAP_CONTENT);
            lp.addRule(android.widget.RelativeLayout.CENTER_VERTICAL);
            lp.addRule(android.widget.RelativeLayout.ALIGN_PARENT_START);
            ((android.widget.RelativeLayout) button).addView(label, lp);
        } catch (Throwable t) {
            Log.e(TAG, "addLabel failed: " + t, t);
        }
    }

    /** Find the first TextView inside the source row and copy its text size/
     * color/typeface onto our label; fall back to sane defaults if the
     * source row has no TextView child (best-effort, never throws). */
    private void copyLabelStyle(Object systemButton, android.widget.TextView label) {
        android.widget.TextView srcLabel = findFirstTextView((android.view.View) systemButton);
        if (srcLabel == null) {
            label.setTextColor(0xFFFFFFFF);
            label.setTextSize(16f);
            return;
        }
        label.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, srcLabel.getTextSize());
        label.setTextColor(srcLabel.getCurrentTextColor());
        label.setTypeface(srcLabel.getTypeface());
        label.setGravity(srcLabel.getGravity());
    }

    private android.widget.TextView findFirstTextView(android.view.View v) {
        if (v instanceof android.widget.TextView) return (android.widget.TextView) v;
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup vg = (android.view.ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                android.widget.TextView found = findFirstTextView(vg.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
    }

    /** Build an OnClickListener that launches ru.voboost.MainActivity. */
    private Object makeClickListener(Reflect r, Object activity) {
        // The real implementation needs a generated OnClickListener class (the
        // JS agent uses registerClassSafe for a dynamic proxy). On Android we
        // can use Proxy.newProxyInstance with an InvocationHandler.
        try {
            Class<?> onClickListener = r.use("android.view.View$OnClickListener");
            if (onClickListener == null) return null;
            ClassLoader cl = onClickListener.getClassLoader();
            return java.lang.reflect.Proxy.newProxyInstance(cl, new Class<?>[]{onClickListener},
                new java.lang.reflect.InvocationHandler() {
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        if (method.getName().equals("onClick")) {
                            startApp(r, activity);
                        }
                        return null;
                    }
                });
        } catch (Throwable t) {
            Log.e(TAG, "makeClickListener failed: " + t);
            return null;
        }
    }

    /** Launch ru.voboost.MainActivity with an explicit-component intent. */
    private void startApp(Reflect r, Object activity) {
        try {
            Class<?> intentCls = r.use("android.content.Intent");
            Class<?> componentNameCls = r.use("android.content.ComponentName");
            Class<?> animUtilsCls = r.use(ACTIVITY_ANIM_UTILS);
            if (intentCls == null || componentNameCls == null || animUtilsCls == null) {
                Log.e(TAG, "intent/component/anim classes unavailable");
                return;
            }
            Object context = callAppContext(r, activity);
            Object intent = r.newInstance("android.content.Intent", new Object[0]);
            if (intent == null) return;
            Object component = r.newInstance("android.content.ComponentName", TARGET_PACKAGE, TARGET_ACTIVITY);
            callVoid(r, intent, "setComponent", component);
            callVoid(r, intent, "addFlags", FLAG_ACTIVITY_NEW_TASK);
            // ActivityAnimUtils.startActivityByAnim(context, intent)
            Object animUtils = animUtilsCls; // static method
            Method m = findStatic(animUtilsCls, "startActivityByAnim", context, intent);
            if (m != null) { m.setAccessible(true); m.invoke(null, context, intent); }
            Log.i(TAG, "launched " + TARGET_ACTIVITY);
        } catch (Throwable t) {
            Log.e(TAG, "startApp failed: " + t);
        }
    }

    private Object callAppContext(Reflect r, Object activity) {
        try {
            Class<?> activityThread = r.use("android.app.ActivityThread");
            if (activityThread == null) return activity;
            Object at = callStatic(r, activityThread, "currentApplication");
            if (at == null) return activity;
            return r.call(at, "getApplicationContext");
        } catch (Throwable t) {
            return activity;
        }
    }

    private void copyPadding(Reflect r, Object src, Object dst) {
        try {
            int l = (int) (Integer) r.call(src, "getPaddingLeft");
            int t = (int) (Integer) r.call(src, "getPaddingTop");
            int rr = (int) (Integer) r.call(src, "getPaddingRight");
            int b = (int) (Integer) r.call(src, "getPaddingBottom");
            callVoid(r, dst, "setPadding", l, t, rr, b);
        } catch (Throwable ignored) {}
    }

    private void insertBeforeSystem(Reflect r, Object container, Object button, Object systemButton) {
        try {
            Integer sysId = (Integer) r.call(systemButton, "getId");
            int count = (int) (Integer) r.call(container, "getChildCount");
            int insertAt = -1;
            for (int i = 0; i < count; i++) {
                Object child = r.call(container, "getChildAt", i);
                Integer childId = (Integer) r.call(child, "getId");
                if (sysId != null && childId != null && childId.equals(sysId)) { insertAt = i; break; }
            }
            if (insertAt >= 0) callVoid(r, container, "addView", button, insertAt);
            else callVoid(r, container, "addView", button);
        } catch (Throwable t) {
            Log.e(TAG, "insertBeforeSystem failed: " + t);
        }
    }

    private void callVoid(Reflect r, Object obj, String name, Object... args) {
        r.call(obj, name, args);
    }

    private Object callStatic(Reflect r, Class<?> cls, String name, Object... args) {
        try {
            Method m = findStatic(cls, name, args);
            if (m == null) return null;
            m.setAccessible(true);
            return m.invoke(null, args);
        } catch (Throwable t) { return null; }
    }

    private static Method findStatic(Class<?> cls, String name, Object... args) {
        if (cls == null) return null;
        for (Method m : cls.getDeclaredMethods()) {
            if (!m.getName().equals(name)) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != (args == null ? 0 : args.length)) continue;
            boolean ok = true;
            for (int i = 0; i < pts.length; i++) {
                if (args[i] == null) continue;
                Class<?> w = pts[i].isPrimitive() ? wrap(pts[i]) : pts[i];
                if (!w.isInstance(args[i])) { ok = false; break; }
            }
            if (ok) return m;
        }
        return null;
    }

    private static Class<?> wrap(Class<?> p) {
        if (p == int.class) return Integer.class;
        if (p == long.class) return Long.class;
        if (p == boolean.class) return Boolean.class;
        return p;
    }

    @Override
    public void stop() {
        if (unhook != null) unhook.unhook();
        // Remove inserted buttons (best-effort); the activity may be gone.
        for (Map.Entry<Object, Object> e : inserted.entrySet()) {
            try {
                Object btn = e.getValue();
                Object parent = ctx != null ? ctx.reflect().call(btn, "getParent") : null;
                if (parent != null) callVoid(ctx.reflect(), parent, "removeView", btn);
            } catch (Throwable ignored) {}
        }
        inserted.clear();
        Log.i(TAG, "stopped");
    }
}
