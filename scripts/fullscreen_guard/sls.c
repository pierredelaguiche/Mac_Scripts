// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
//
// The only file that talks to the WindowServer. Private SkyLight functions
// are resolved at runtime, so a macOS that drops one leaves the guard off
// instead of failing to launch.
#include "fsg.h"
#include <math.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ColorSync/ColorSync.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <string.h>

typedef void (*fsg_notify_cb)(uint32_t, void *, size_t, void *);
static struct {
    int (*main_connection)(void);
    CFArrayRef (*copy_managed_display_spaces)(int cid);
    int (*set_current_space)(int cid, CFStringRef display, uint64_t space);
    int (*show_spaces)(int cid, CFArrayRef spaces);
    int (*hide_spaces)(int cid, CFArrayRef spaces);
    int (*register_notify)(int cid, fsg_notify_cb cb, uint32_t event, void *ctx);
    int (*get_event_port)(int cid, mach_port_t *port);
    CGEventRef (*next_event)(int cid);
    int cid;
} api;

bool fsg_sls_load(void) {
    void *h = RTLD_DEFAULT;
    api.main_connection = dlsym(h, "SLSMainConnectionID");
    api.copy_managed_display_spaces = dlsym(h, "SLSCopyManagedDisplaySpaces");
    api.set_current_space = dlsym(h, "SLSManagedDisplaySetCurrentSpace");
    api.show_spaces = dlsym(h, "SLSShowSpaces");
    api.hide_spaces = dlsym(h, "SLSHideSpaces");
    api.register_notify = dlsym(h, "SLSRegisterConnectionNotifyProc");
    api.get_event_port = dlsym(h, "SLSGetEventPort");
    api.next_event = dlsym(h, "SLEventCreateNextEvent");
    if (!api.main_connection || !api.copy_managed_display_spaces || !api.set_current_space ||
        !api.show_spaces || !api.hide_spaces || !api.register_notify ||
        !api.get_event_port || !api.next_event) return false;
    api.cid = api.main_connection();
    return api.cid != 0;
}

static uint64_t number64(CFTypeRef n) {
    long long v = 0;
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberLongLongType, &v);
    return (uint64_t)v;
}

uint8_t fsg_sls_read(struct fsg_display_read *out, uint8_t cap) {
    CFArrayRef displays = api.copy_managed_display_spaces(api.cid);
    if (!displays) return 0;
    uint8_t n = 0;
    for (CFIndex i = 0; i < CFArrayGetCount(displays) && n < cap; i++) {
        CFDictionaryRef d = CFArrayGetValueAtIndex(displays, i);
        CFArrayRef spaces = CFDictionaryGetValue(d, CFSTR("Spaces"));
        CFStringRef uuid = CFDictionaryGetValue(d, CFSTR("Display Identifier"));
        if (!spaces || CFArrayGetCount(spaces) == 0 || !uuid) continue;
        struct fsg_display_read *r = &out[n];
        memset(r, 0, sizeof *r);
        CFStringGetCString(uuid, r->uuid, FSG_UUID_LEN, kCFStringEncodingUTF8);
        for (CFIndex s = 0; s < CFArrayGetCount(spaces) && r->n_spaces < FSG_MAX_SPACES; s++) {
            CFDictionaryRef sp = CFArrayGetValueAtIndex(spaces, s);
            r->spaces[r->n_spaces] = number64(CFDictionaryGetValue(sp, CFSTR("id64")));
            if (number64(CFDictionaryGetValue(sp, CFSTR("type"))) == 4)
                r->fullscreen_mask |= 1ull << r->n_spaces;
            r->n_spaces++;
        }
        CFDictionaryRef cur = CFDictionaryGetValue(d, CFSTR("Current Space"));
        if (cur) r->current = number64(CFDictionaryGetValue(cur, CFSTR("id64")));
        n++;
    }
    CFRelease(displays);
    return n;
}

bool fsg_sls_set_current(const char *uuid, uint64_t from, uint64_t to) {
    CFStringRef display = CFStringCreateWithCString(NULL, uuid, kCFStringEncodingUTF8);
    CFNumberRef toN = CFNumberCreate(NULL, kCFNumberLongLongType, &to);
    CFNumberRef fromN = CFNumberCreate(NULL, kCFNumberLongLongType, &from);
    CFArrayRef toA = CFArrayCreate(NULL, (const void **)&toN, 1, &kCFTypeArrayCallBacks);
    CFArrayRef fromA = CFArrayCreate(NULL, (const void **)&fromN, 1, &kCFTypeArrayCallBacks);
    // Show, switch, then hide. The reverse order (hide first, to avoid the
    // desktop's icons drawing over full screen for a frame) is accepted by
    // the WindowServer but not redrawn: the display kept showing its desktop
    // until the Dock next redrew it (tested 2026-12-15, macOS 27).
    api.show_spaces(api.cid, toA);
    int rc = api.set_current_space(api.cid, display, to);
    api.hide_spaces(api.cid, fromA);
    CFRelease(fromA); CFRelease(toA); CFRelease(fromN); CFRelease(toN); CFRelease(display);
    return rc == 0;
}

// ---- The click in Mission Control ----------------------------------------
// A listen-only tap on the mouse: it only reads, needs no permission for
// mouse events, and is switched on only while Mission Control is open.

static CFMachPortRef g_tap;
static void (*g_on_click)(void);
static void (*g_on_enter)(void);
static bool g_watching;
static CGPoint g_down;
static CGDirectDisplayID g_pointer_display;

static CGEventRef tap_event(CGEventTapProxy proxy, CGEventType type, CGEventRef e, void *ctx) {
    (void)proxy; (void)ctx;
    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        if (g_watching) CGEventTapEnable(g_tap, true);
    } else if (type == kCGEventMouseMoved) {
        CGDirectDisplayID id; uint32_t n = 0;
        if (CGGetDisplaysWithPoint(CGEventGetLocation(e), 1, &id, &n) == kCGErrorSuccess && n && id != g_pointer_display) {
            g_pointer_display = id;
            if (g_on_enter) g_on_enter();
        }
    } else if (type == kCGEventLeftMouseDown) {
        g_down = CGEventGetLocation(e);
    } else if (type == kCGEventLeftMouseUp) {
        CGPoint up = CGEventGetLocation(e);
        // A drag (moving a window between Spaces) is not a choice.
        if (fabs(up.x - g_down.x) < 8 && fabs(up.y - g_down.y) < 8 && g_on_click) g_on_click();
    }
    return e;
}

bool fsg_sls_click_tap(void (*on_click)(void)) {
    g_on_click = on_click;
    g_tap = CGEventTapCreate(kCGSessionEventTap, kCGHeadInsertEventTap, kCGEventTapOptionListenOnly,
                             CGEventMaskBit(kCGEventLeftMouseDown) | CGEventMaskBit(kCGEventLeftMouseUp) |
                                 CGEventMaskBit(kCGEventMouseMoved),
                             tap_event, NULL);
    if (!g_tap) return false;
    CFRunLoopSourceRef src = CFMachPortCreateRunLoopSource(NULL, g_tap, 0);
    CFRunLoopAddSource(CFRunLoopGetCurrent(), src, kCFRunLoopCommonModes);
    CFRelease(src);
    CGEventTapEnable(g_tap, false);
    return true;
}

void fsg_sls_on_pointer_display_change(void (*on_enter)(void)) { g_on_enter = on_enter; }

void fsg_sls_click_watch(bool on) {
    g_watching = on;
    g_pointer_display = kCGNullDirectDisplay;   // the first move reports where the pointer is
    if (on) {
        CGEventRef e = CGEventCreate(NULL);
        if (e) {
            uint32_t n = 0;
            if (CGGetDisplaysWithPoint(CGEventGetLocation(e), 1, &g_pointer_display, &n) != kCGErrorSuccess || !n)
                g_pointer_display = kCGNullDirectDisplay;
            CFRelease(e);
        }
    }
    if (g_tap) CGEventTapEnable(g_tap, on);
}

// ---- The Dock's Move-a-Space shortcut --------------------------------------
// A switch the guard makes itself is not the Dock's: in Mission Control the
// outline, the preview and the screen then disagree. The Dock's own shortcut
// keeps them together (measured 2026-12-17). Keys only, so the pointer is never
// moved.

static struct { CGKeyCode code; CGEventFlags flags; } g_keys[2];   // [0] left, [1] right

static bool read_hotkey(CFDictionaryRef all, const char *id, int slot) {
    CFStringRef k = CFStringCreateWithCString(NULL, id, kCFStringEncodingUTF8);
    CFDictionaryRef hk = all ? CFDictionaryGetValue(all, k) : NULL;
    CFRelease(k);
    if (!hk || CFGetTypeID(hk) != CFDictionaryGetTypeID()) return false;
    CFBooleanRef on = CFDictionaryGetValue(hk, CFSTR("enabled"));
    CFDictionaryRef v = CFDictionaryGetValue(hk, CFSTR("value"));
    CFArrayRef params = v && CFGetTypeID(v) == CFDictionaryGetTypeID() ? CFDictionaryGetValue(v, CFSTR("parameters")) : NULL;
    if (!on || !CFBooleanGetValue(on) || !params || CFArrayGetCount(params) < 3) return false;
    long code = 0, mods = 0;
    CFNumberGetValue(CFArrayGetValueAtIndex(params, 1), kCFNumberLongType, &code);
    CFNumberGetValue(CFArrayGetValueAtIndex(params, 2), kCFNumberLongType, &mods);
    g_keys[slot].code = (CGKeyCode)code;
    g_keys[slot].flags = (CGEventFlags)mods;   // the same bits as CGEventFlags
    return true;
}

bool fsg_sls_space_keys_load(void) {
    if (!CGPreflightPostEventAccess()) return false;
    CFPropertyListRef all = CFPreferencesCopyAppValue(CFSTR("AppleSymbolicHotKeys"), CFSTR("com.apple.symbolichotkeys"));
    bool ok = all && CFGetTypeID(all) == CFDictionaryGetTypeID() &&
              read_hotkey(all, "79", 0) && read_hotkey(all, "81", 1);   // Move left / right a space
    if (all) CFRelease(all);
    return ok;
}

void fsg_sls_press_space_keys(int steps) {
    int slot = steps > 0;
    for (int i = 0; i < (steps < 0 ? -steps : steps); i++) {
        CGEventRef d = CGEventCreateKeyboardEvent(NULL, g_keys[slot].code, true);
        CGEventRef u = CGEventCreateKeyboardEvent(NULL, g_keys[slot].code, false);
        if (d && u) {
            CGEventSetFlags(d, g_keys[slot].flags);
            CGEventSetFlags(u, g_keys[slot].flags);
            CGEventPost(kCGHIDEventTap, d);
            CGEventPost(kCGHIDEventTap, u);
        }
        if (d) CFRelease(d);
        if (u) CFRelease(u);
    }
}

bool fsg_sls_dock_overlay_visible(void) {
    // Not kCGWindowListExcludeDesktopElements: the Dock's window counts as
    // one, and leaving it out made Mission Control look closed while open.
    CFArrayRef wins = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
    if (!wins) return true;   // unknown: keep waiting rather than act during Mission Control
    bool visible = false;
    for (CFIndex i = 0; i < CFArrayGetCount(wins) && !visible; i++) {
        CFDictionaryRef w = CFArrayGetValueAtIndex(wins, i);
        CFStringRef owner = CFDictionaryGetValue(w, kCGWindowOwnerName);
        CFNumberRef layer = CFDictionaryGetValue(w, kCGWindowLayer);
        int l = 0;
        if (layer) CFNumberGetValue(layer, kCFNumberIntType, &l);
        // The Dock draws Mission Control in its own window at the Dock level.
        visible = owner && l == kCGDockWindowLevel && CFStringCompare(owner, CFSTR("Dock"), 0) == kCFCompareEqualTo;
    }
    CFRelease(wins);
    return visible;
}

int fsg_sls_pointer_display(const struct fsg_model *m) {
    CGEventRef e = CGEventCreate(NULL);
    if (!e) return -1;
    CGPoint p = CGEventGetLocation(e);
    CFRelease(e);
    CGDirectDisplayID id; uint32_t count = 0;
    if (CGGetDisplaysWithPoint(p, 1, &id, &count) != kCGErrorSuccess || count == 0) return -1;
    // Spaces names a display by its UUID, and on some systems the main one
    // as "Main": match either.
    char uuid[FSG_UUID_LEN] = "";
    CFUUIDRef u = CGDisplayCreateUUIDFromDisplayID(id);
    if (u) {
        CFStringRef s = CFUUIDCreateString(NULL, u);
        CFStringGetCString(s, uuid, sizeof uuid, kCFStringEncodingUTF8);
        CFRelease(s); CFRelease(u);
    }
    bool is_main = id == CGMainDisplayID();
    for (uint8_t i = 0; i < m->n; i++)
        if ((uuid[0] && strcmp(m->d[i].uuid, uuid) == 0) || (is_main && strcmp(m->d[i].uuid, "Main") == 0)) return i;
    return -1;
}

/// SkyLight hands its notifications to a process when that process services
/// its connection's event port. An app does that in its event loop; here a
/// run loop source on the port does it, so no AppKit is loaded (3 MB footprint
/// against 7 MB with NSApplication, measured on macOS 27).
static void drain_events(CFMachPortRef port, void *msg, CFIndex size, void *info) {
    (void)port; (void)msg; (void)size; (void)info;
    CGEventRef e;
    while ((e = api.next_event(api.cid))) CFRelease(e);
}

bool fsg_sls_attach_run_loop(void) {
    mach_port_t port = MACH_PORT_NULL;
    if (api.get_event_port(api.cid, &port) != 0 || port == MACH_PORT_NULL) return false;
    CFMachPortRef mp = CFMachPortCreateWithPort(NULL, port, drain_events, NULL, NULL);
    if (!mp) return false;
    CFRunLoopSourceRef src = CFMachPortCreateRunLoopSource(NULL, mp, 0);
    CFRunLoopAddSource(CFRunLoopGetCurrent(), src, kCFRunLoopCommonModes);
    CFRelease(src);
    return true;   // the port lives as long as the process
}

bool fsg_sls_register(uint32_t event, fsg_notify_cb cb, void *ctx) {
    return api.register_notify(api.cid, cb, event, ctx) == 0;
}

uint64_t fsg_now_ns(void) {
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    return mach_absolute_time() * tb.numer / tb.denom;
}
