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
 * - deep-clone the system settings button (mainMenuItemSystemSetting) as a
 *   full, independent view-tree copy — same concrete classes, same
 *   drawables/background/foreground/elevation/chevron/icon — then retarget
 *   its label text and click listener (see deepCloneView);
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

    /** Clone the system settings button (as a full, independent view-tree copy
     * — same classes, same drawables/text/chevron) and insert it before the
     * original, then retarget its text and click listener. */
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
        Object systemButtonObj = r.getField(binding, "mainMenuItemSystemSetting");
        if (systemButtonObj == null) { Log.e(TAG, "mainMenuItemSystemSetting missing"); return null; }
        android.view.View systemButton = (android.view.View) systemButtonObj;

        Object content = r.use("android.app.ActivityThread") == null
            ? activity
            : callAppContext(r, activity);
        android.content.Context appContext = (android.content.Context) content;

        // Clone the last regular feature row (e.g. "Vehicle health"), not the
        // RelativeLayout-based Settings row: Settings is a ViewGroup with a
        // separate TextView+ImageView child, and copyChrome makes every
        // cloned node clickable/focusable — its child TextView then silently
        // steals the tap before it reaches the row's own OnClickListener, and
        // its own bottomMargin (15, Settings' pinned-row spacing, not normal
        // row spacing) doesn't match. A regular row is a single leaf
        // TextView/CompoundButton — no child to steal the tap, and its own
        // LayoutParams already carry normal inter-row spacing verbatim.
        android.view.View lastRow = lastGroupRow(itemsLayout);
        if (lastRow == null) { Log.e(TAG, "lastGroupRow not found"); return null; }
        android.view.View button = deepCloneView(appContext, lastRow);
        if (button == null) { Log.e(TAG, "deepCloneView failed"); return null; }
        button.setId(android.view.View.NO_ID);

        // Retarget the clone's own label text and center it: the source row
        // is left-aligned like its siblings, but this is our own standalone
        // nav button, not a tab — it gets its own centered style.
        android.widget.TextView label = findFirstTextView(button);
        if (label != null) {
            label.setText(MENU_TITLE);
            label.setGravity(android.view.Gravity.CENTER);
            attachChevron(label, systemButton);
        }

        // Launch immediately on tap, no selection/checked-toggle animation:
        // a regular row is a real CompoundButton (BoldRadioButton), and its
        // default touch dispatch always calls performClick() -> toggle()
        // internally before notifying an OnClickListener — that toggle is
        // exactly the "select this tab" highlight flash seen on the other
        // rows. Consuming the touch event ourselves (returning true) means
        // the view's own touch handling, and therefore toggle(), never runs.
        button.setOnTouchListener(new android.view.View.OnTouchListener() {
            @Override
            public boolean onTouch(android.view.View v, android.view.MotionEvent event) {
                if (event.getAction() == android.view.MotionEvent.ACTION_UP) {
                    startApp(r, activity);
                }
                return true;
            }
        });

        // Insert right after the source row, in its own parent (the
        // scrolling feature-row group) — visually right above Settings,
        // which is pinned separately as itemsLayout's own last child.
        android.view.ViewGroup parent = (android.view.ViewGroup) lastRow.getParent();
        parent.addView(button, parent.indexOfChild(lastRow) + 1);
        return button;
    }

    /** Margin from the row's right edge to the chevron, matching the real
     * mainMenuItemSystemSetting row's ImageView (android:layout_marginRight,
     * ground truth from the decompiled activity_car_setting.xml: the row is
     * 268dp wide with textAlignment="center" on a same-width TextView, and
     * the 30x30dp chevron ImageView is a SEPARATE view pinned via
     * alignParentRight + marginRight — not a compound drawable glued to the
     * text. On this device dp==px (the chevron PNGs ship only at mdpi/1x). */
    private static final int CHEVRON_MARGIN_END_PX = 26;

    /** Attach a chevron to label's end, sized to the Settings row's own
     * ImageView box (its actual LayoutParams w/h) rather than the drawable's
     * intrinsic size — the intrinsic size of the underlying StateListDrawable
     * asset does not match the 30x30 box it is normally constrained to.
     *
     * The real Settings row's text and chevron are fully independent views
     * (text centered in its own 268dp box, chevron separately pinned to the
     * row's right edge) — there is no "gap from text" in the source at all.
     * Our row is a single leaf (no child views to position independently),
     * so the closest faithful reproduction is a compound "end" drawable
     * pinned via paddingRight = the same 26px margin-from-edge the real
     * ImageView uses, with the label simply gravity=CENTER like the real
     * TextView's textAlignment="center" — not padding tricks aimed at
     * pulling the chevron close to the text, which the source never does.
     *
     * A compound "end" drawable also shrinks the AVAILABLE area gravity=CENTER
     * centers the text within (it subtracts paddingRight + drawable width
     * from the right side only) — with paddingRight=26 alone the text lands
     * off-center (shifted left by roughly half the drawable's footprint).
     * paddingLeft = paddingRight + chevronWidth cancels that asymmetry so
     * the text still lands at the row's true center, exactly like the real
     * TextView's textAlignment="center" (which has no such reservation to
     * begin with, since its chevron is a fully independent sibling view). */
    private void attachChevron(android.widget.TextView label, android.view.View systemButton) {
        try {
            android.widget.ImageView chevronSrc = findFirstImageView(systemButton);
            if (chevronSrc == null) return;
            android.graphics.drawable.Drawable chevron = cloneDrawable(chevronSrc.getDrawable());
            if (chevron == null) chevron = cloneDrawable(chevronSrc.getBackground());
            if (chevron == null) return;
            android.view.ViewGroup.LayoutParams chevronLp = chevronSrc.getLayoutParams();
            int chevronW = chevronLp != null && chevronLp.width > 0 ? chevronLp.width : chevron.getIntrinsicWidth();
            int chevronH = chevronLp != null && chevronLp.height > 0 ? chevronLp.height : chevron.getIntrinsicHeight();
            chevron.setBounds(0, 0, chevronW, chevronH);
            label.setCompoundDrawables(null, null, chevron, null);
            label.setCompoundDrawablePadding(0);
            label.setPadding(CHEVRON_MARGIN_END_PX + chevronW, label.getPaddingTop(),
                CHEVRON_MARGIN_END_PX, label.getPaddingBottom());
            label.setGravity(android.view.Gravity.CENTER);
        } catch (Throwable t) {
            Log.e(TAG, "attachChevron failed: " + t, t);
        }
    }

    /** Recursively clone a view tree: same concrete class (reflectively
     * instantiated via its (Context) constructor — the standard Android View
     * convention), same LayoutParams/padding/background/foreground/elevation/
     * stateListAnimator, and (for TextView/ImageView) same text/drawable
     * content. Falls back to a same-kind SDK base class (TextView/ImageView/
     * ViewGroup) when the concrete class has no (Context) constructor, and
     * gives up on a single node (returns null, skipped by the caller) rather
     * than throwing, per this agent's defensive-UI philosophy. */
    private android.view.View deepCloneView(android.content.Context ctx, android.view.View src) {
        try {
            android.view.View clone;
            if (src instanceof android.view.ViewGroup) {
                android.view.ViewGroup srcGroup = (android.view.ViewGroup) src;
                android.view.ViewGroup group = (android.view.ViewGroup) instantiateSameOrFallback(ctx, src);
                if (group == null) return null;
                for (int i = 0; i < srcGroup.getChildCount(); i++) {
                    android.view.View srcChild = srcGroup.getChildAt(i);
                    android.view.View childClone = deepCloneView(ctx, srcChild);
                    if (childClone == null) continue;
                    group.addView(childClone);
                }
                clone = group;
            } else {
                clone = instantiateSameOrFallback(ctx, src);
                if (clone == null) return null;
                if (src instanceof android.widget.TextView) {
                    android.widget.TextView srcTv = (android.widget.TextView) src;
                    android.widget.TextView tv = (android.widget.TextView) clone;
                    tv.setText(srcTv.getText());
                    tv.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, srcTv.getTextSize());
                    tv.setTextColor(srcTv.getCurrentTextColor());
                    tv.setTypeface(srcTv.getTypeface());
                    tv.setGravity(srcTv.getGravity());
                    android.graphics.drawable.Drawable[] cd = srcTv.getCompoundDrawables();
                    tv.setCompoundDrawablesWithIntrinsicBounds(
                        cloneDrawable(cd[0]), cloneDrawable(cd[1]), cloneDrawable(cd[2]), cloneDrawable(cd[3]));
                    tv.setCompoundDrawablePadding(srcTv.getCompoundDrawablePadding());
                } else if (src instanceof android.widget.ImageView) {
                    android.widget.ImageView srcIv = (android.widget.ImageView) src;
                    android.widget.ImageView iv = (android.widget.ImageView) clone;
                    android.graphics.drawable.Drawable d = cloneDrawable(srcIv.getDrawable());
                    if (d != null) iv.setImageDrawable(d);
                    iv.setScaleType(srcIv.getScaleType());
                }
                // CompoundButton (RadioButton/CheckBox) keeps its selection
                // indicator in a separate buttonDrawable, not background —
                // the TextView branch above never touches it. Missing this
                // is exactly why a bare-constructed clone shows the stock
                // Android radio circle instead of the source row's own
                // (often hidden/custom) indicator.
                if (src instanceof android.widget.CompoundButton) {
                    android.widget.CompoundButton srcCb = (android.widget.CompoundButton) src;
                    android.widget.CompoundButton cb = (android.widget.CompoundButton) clone;
                    cb.setButtonDrawable(cloneDrawable(srcCb.getButtonDrawable()));
                    cb.setChecked(srcCb.isChecked());
                }
            }
            // The root of this clone (not just its children, handled by the
            // recursive calls above) needs its own LayoutParams copied —
            // addView(view, index) without them falls back to the parent's
            // generateDefaultLayoutParams() (wrap_content, no margins),
            // which is exactly what produced the wrong indent/centering and
            // missing spacing before an inserted clone.
            if (src.getLayoutParams() != null) {
                clone.setLayoutParams(cloneLayoutParams(src.getLayoutParams()));
            }
            copyChrome(src, clone);
            clone.setPadding(src.getPaddingLeft(), src.getPaddingTop(),
                src.getPaddingRight(), src.getPaddingBottom());
            return clone;
        } catch (Throwable t) {
            Log.e(TAG, "deepCloneView failed for " + src.getClass().getName() + ": " + t, t);
            return null;
        }
    }

    /** Instantiate the same concrete class as src via its (Context)
     * constructor; if that constructor doesn't exist (a custom vendor view
     * with only e.g. a (Context, AttributeSet) constructor), fall back to
     * the closest SDK base type we can construct plainly. */
    private android.view.View instantiateSameOrFallback(android.content.Context ctx, android.view.View src) {
        try {
            java.lang.reflect.Constructor<? extends android.view.View> c =
                src.getClass().getConstructor(android.content.Context.class);
            return c.newInstance(ctx);
        } catch (Throwable ignored) {
            // Fall through to an SDK-base fallback below.
        }
        if (src instanceof android.widget.TextView) return new android.widget.TextView(ctx);
        if (src instanceof android.widget.ImageView) return new android.widget.ImageView(ctx);
        if (src instanceof android.widget.LinearLayout) return new android.widget.LinearLayout(ctx);
        if (src instanceof android.widget.FrameLayout) return new android.widget.FrameLayout(ctx);
        if (src instanceof android.view.ViewGroup) return new android.widget.RelativeLayout(ctx);
        return null;
    }

    /** Clone a drawable via its ConstantState so two views never share (and
     * desync) the same mutable Drawable instance. */
    private android.graphics.drawable.Drawable cloneDrawable(android.graphics.drawable.Drawable d) {
        if (d == null) return null;
        android.graphics.drawable.Drawable.ConstantState cs = d.getConstantState();
        return cs != null ? cs.newDrawable().mutate() : d;
    }

    /** Clone LayoutParams via the concrete params' own copy constructor, so
     * the type matches what the destination parent expects. RelativeLayout.
     * LayoutParams MUST be checked before the generic MarginLayoutParams case
     * below (it is a MarginLayoutParams subclass) — falling through to the
     * generic copy constructor drops its alignment rules array
     * (ALIGN_PARENT_END/CENTER_VERTICAL/etc.), which is exactly what
     * repositioned the chevron and icon to the top-left default. */
    private android.view.ViewGroup.LayoutParams cloneLayoutParams(android.view.ViewGroup.LayoutParams lp) {
        if (lp instanceof android.widget.RelativeLayout.LayoutParams) {
            return new android.widget.RelativeLayout.LayoutParams((android.widget.RelativeLayout.LayoutParams) lp);
        }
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

    /** Find the first TextView inside a view tree (used to retarget the
     * clone's label text without disturbing any other child, e.g. an icon or
     * chevron). */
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

    /** Find the first ImageView inside a view tree (used to source the
     * Settings row's chevron drawable for the Voboost row). */
    private android.widget.ImageView findFirstImageView(android.view.View v) {
        if (v instanceof android.widget.ImageView) return (android.widget.ImageView) v;
        if (v instanceof android.view.ViewGroup) {
            android.view.ViewGroup vg = (android.view.ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                android.widget.ImageView found = findFirstImageView(vg.getChildAt(i));
                if (found != null) return found;
            }
        }
        return null;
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

    /** The last row of the scrolling feature-row group — itemsLayout's own
     * direct children turned out to be just [rowsGroup, mainMenuItemSystemSetting]
     * (Settings is pinned as itemsLayout's own last child, separate from the
     * group of regular rows above it) — used as the real-world reference for
     * "the same spacing as the previous item" rather than a hardcoded guess. */
    private android.view.View lastGroupRow(Object itemsLayoutObj) {
        if (!(itemsLayoutObj instanceof android.view.ViewGroup)) return null;
        android.view.ViewGroup itemsLayout = (android.view.ViewGroup) itemsLayoutObj;
        if (itemsLayout.getChildCount() == 0) return null;
        android.view.View child0 = itemsLayout.getChildAt(0);
        if (!(child0 instanceof android.view.ViewGroup)) return null;
        android.view.ViewGroup group = (android.view.ViewGroup) child0;
        if (group.getChildCount() == 0) return null;
        return group.getChildAt(group.getChildCount() - 1);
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
