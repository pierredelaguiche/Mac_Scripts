// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
//
// Event → model → decision → verified restore. Runs on the thread whose run
// loop services the WindowServer connection: in the helper, an otherwise idle
// main thread, so nothing delays a notification.
#include "fsg.h"
#include <CoreGraphics/CoreGraphics.h>
#include <stdio.h>
#include <string.h>

static struct fsg_model g_model;
static struct fsg_overlay g_overlay;
static const uint32_t *g_events;
static uint8_t g_n_events;

/// Rebuilds from a full read, keeping per-display history. `fresh` clears
/// the breakers: used when displays are reconfigured.
static void reload(bool fresh) {
    struct fsg_display_read reads[FSG_MAX_DISPLAYS];
    uint8_t n = fsg_sls_read(reads, FSG_MAX_DISPLAYS);
    if (n == 0) return;
    fsg_model_load(&g_model, reads, n);
    if (fresh) for (uint8_t i = 0; i < g_model.n; i++) g_model.d[i].tripped = false;
}

/// Brings the model up to date after an event. Each display whose Space list
/// is unchanged takes only its new current Space, which keeps the
/// full-screen history; a changed list rebuilds.
static void refresh(void) {
    struct fsg_display_read reads[FSG_MAX_DISPLAYS];
    uint8_t n = fsg_sls_read(reads, FSG_MAX_DISPLAYS);
    if (n == 0) return;
    bool same = n == g_model.n;
    for (uint8_t i = 0; same && i < n; i++) {
        const struct fsg_display *d = &g_model.d[i];
        same = strcmp(d->uuid, reads[i].uuid) == 0 && d->n_spaces == reads[i].n_spaces &&
               d->fullscreen_mask == reads[i].fullscreen_mask &&
               memcmp(d->spaces, reads[i].spaces, sizeof(uint64_t) * d->n_spaces) == 0;
    }
    if (!same) { fsg_model_load(&g_model, reads, n); return; }
    for (uint8_t i = 0; i < n; i++)
        if (!fsg_model_apply_current(&g_model, i, reads[i].current)) { reload(false); return; }
}

/// The restore path, rare by design, so it can afford one more full read:
/// the WindowServer must still show `r->from` on that display, and `r->to`
/// must still be a full-screen Space there.
static bool verified(const struct fsg_restore *r) {
    struct fsg_display_read reads[FSG_MAX_DISPLAYS];
    uint8_t n = fsg_sls_read(reads, FSG_MAX_DISPLAYS);
    for (uint8_t i = 0; i < n; i++) {
        if (strcmp(reads[i].uuid, g_model.d[r->display].uuid) != 0) continue;
        if (reads[i].current != r->from) return false;
        for (uint8_t s = 0; s < reads[i].n_spaces; s++)
            if (reads[i].spaces[s] == r->to) return (reads[i].fullscreen_mask >> s) & 1;
        return false;
    }
    return false;
}

/// Set by events that change the Space list. Cleared by the rebuild the next
/// decision does first, so frequent layout events cost nothing on their own.
static bool g_stale;
static bool g_verbose;
static bool g_respect_pointer = true;

void fsg_engine_set_verbose(bool on) { g_verbose = on; }

/// Verbose lines carry the wall-clock time, so they line up with what the
/// user saw.
#define VLOG(...) do { if (g_verbose) { \
    fprintf(stderr, "%.3f ", CFAbsoluteTimeGetCurrent() + kCFAbsoluteTimeIntervalSince1970); \
    fprintf(stderr, __VA_ARGS__); fflush(stderr); } } while (0)
void fsg_engine_set_respect_pointer(bool on) { g_respect_pointer = on; }

static void decide_and_restore(uint8_t display) {
    // -1 reads as "pointer elsewhere": with the setting off, every display is guarded.
    int pointer = g_respect_pointer ? fsg_sls_pointer_display(&g_model) : -1;
    struct fsg_display *d = &g_model.d[display];
    if (pointer == (int)display) {
        // The user left full screen here on purpose: never undo that later.
        if (!fsg_is_fullscreen(d, d->current) && d->last_fullscreen) {
            d->last_fullscreen = 0;
            VLOG("fsg: %s left full screen under the pointer: left alone\n", d->uuid);
        }
        return;
    }
    uint64_t now = fsg_now_ns();
    struct fsg_restore r;
    if (!fsg_decide(&g_model, display, pointer, now, &r)) return;
    if (!verified(&r)) {
        VLOG("fsg: skip display %s: WindowServer no longer matches\n", d->uuid);
        return;
    }

    bool ok = fsg_sls_set_current(d->uuid, r.from, r.to);
    if (ok) fsg_note_restore(&g_model, display, now);
    VLOG("fsg: restore display %s %llu -> %llu %s (decide+verify+restore %.3f ms)%s\n",
                d->uuid, (unsigned long long)r.from, (unsigned long long)r.to,
                ok ? "ok" : "FAILED", (double)(fsg_now_ns() - now) / 1e6,
                d->tripped ? " [breaker tripped]" : "");
}

// ---- Mission Control ----------------------------------------------------
// While it is open every full-screen display shows its desktop; that is
// Mission Control's, and the guard leaves it. The one moment a switch back is
// both safe and drawn is the user's click: the choice is made, and the Dock
// has not yet drawn the close. A switch made after the close is accepted by
// the WindowServer but not drawn, and the Dock pulls the display out again on
// its next animation (measured 2026-12-15). So the guard acts at the click,
// and only then: on every other display that was in full screen before.

static void put_others_back(const char *why) {
    VLOG("fsg: %s: putting other displays back\n", why);
    refresh();
    g_stale = false;
    for (uint8_t i = 0; i < g_model.n; i++) decide_and_restore(i);
}

/// A click (press and release in place) while Mission Control is open: the
/// display under it keeps what the user picked; every other display goes
/// back. One change per display per Mission Control.
static void on_click(void) {
    if (g_overlay.open) put_others_back("click in Mission Control");
}

// ---- Keeping full screen selected in Mission Control (-M) ---------------
// Mission Control moves each full-screen display to its desktop, and its
// outline follows. The guard steps the selection back with the Dock's own
// shortcut, which acts on the display under the pointer: at once there, and on
// any other display as the pointer enters it. The Dock then draws the
// selection and makes the switch itself, so outline, preview and screen agree.
// A display the pointer never visits goes back at the close, as without -M.

static bool g_mc_select;
static uint64_t g_mc_selected[FSG_MAX_DISPLAYS];   // the desktop Mission Control selected, 0 if none
static uint64_t g_mc_expect[FSG_MAX_DISPLAYS];     // the Dock's switch back the guard asked for

bool fsg_engine_set_mission_control_select(bool on) {
    g_mc_select = on && fsg_sls_space_keys_load();
    return g_mc_select || !on;
}

static void reselect(int display, const char *why) {
    if (!g_mc_select || !g_overlay.open || display < 0 || display >= g_model.n) return;
    struct fsg_display *d = &g_model.d[display];
    uint64_t from = g_mc_selected[display], to = d->last_fullscreen;
    int steps = from && to ? fsg_space_steps(d, from, to) : 0;
    if (!steps) return;
    // Posted after Mission Control closed, the shortcut would switch a
    // display for real: check it is still on screen right before.
    if (!fsg_sls_dock_overlay_visible()) return;
    fsg_sls_press_space_keys(steps);
    g_mc_selected[display] = 0;
    g_mc_expect[display] = to;
    VLOG("fsg: %s: %s selection %llu -> %llu (%d key presses)\n", why, d->uuid, (unsigned long long)from,
         (unsigned long long)to, steps < 0 ? -steps : steps);
}

static void on_pointer_enter(void) {
    if (g_overlay.open) reselect(fsg_sls_pointer_display(&g_model), "pointer entered");
}

static void overlay_changed(bool was_open) {
    if (g_overlay.open == was_open) return;
    if (!g_overlay.open) {
        memset(g_mc_selected, 0, sizeof g_mc_selected);
        memset(g_mc_expect, 0, sizeof g_mc_expect);
    }
    fsg_sls_click_watch(g_overlay.open);
    VLOG("fsg: Mission Control %s\n", g_overlay.open ? "open: waiting for the click" : "over");
}

void fsg_engine_on_event(uint32_t event, void *data, size_t len, void *ctx) {
    (void)ctx;
    uint64_t space = 0;
    switch (fsg_event_decode(event, data, len, &space)) {
    case FSG_IGNORE:
        return;
    case FSG_STALE:
        g_stale = true;
        // Clicking an app window ends Mission Control with a layout event as
        // the Dock's overlay goes: no closing animation to wait for.
        if (event == FSG_EV_SPACES_CHANGED && g_overlay.open && !g_overlay.closing && !g_overlay.n_transient &&
            !fsg_sls_dock_overlay_visible()) {
            fsg_overlay_close(&g_overlay);
            g_overlay.closed_now = false;
            overlay_changed(true);
        }
        return;
    case FSG_CREATED:
        // A Space in no display's list is a transition (Mission Control,
        // its closing, a full-screen animation). Rare: a full read is fine.
        refresh();
        g_stale = false;
        if (fsg_display_of_space(&g_model, space) < 0) {
            bool was_closing = g_overlay.closing;
            fsg_overlay_created(&g_overlay, space, fsg_now_ns());
            VLOG("fsg: transition Space %llu\n", (unsigned long long)space);
            // A closing animation starts with the click; a keyboard close
            // has none. Either way this is the last moment to act.
            if (g_overlay.closing && !was_closing) put_others_back("Mission Control closing");
        }
        return;
    case FSG_DESTROYED:
        g_stale = true;
        if (fsg_overlay_destroyed(&g_overlay, space)) overlay_changed(true);
        return;
    case FSG_SHOWN:
        break;
    }
    // Hot path: one array lookup and write. A rebuild only when the Space
    // list changed since the last decision, or the Space is not known.
    // `prev` is read before any refresh: a refresh already takes the new
    // current Space, and the switch itself is what Mission Control shows by.
    int display = fsg_display_of_space(&g_model, space);
    uint64_t prev = display >= 0 ? g_model.d[display].current : 0;
    if (g_stale) { refresh(); g_stale = false; display = fsg_display_of_space(&g_model, space); }
    if (display < 0 || !fsg_model_apply_current(&g_model, (uint8_t)display, space)) {
        refresh();
        display = fsg_display_of_space(&g_model, space);
        if (display < 0) return;
    }
    if (g_overlay.open && g_mc_expect[display] == space) {
        // The Dock carrying out a selection the guard made: Mission Control
        // stays open.
        g_mc_expect[display] = 0;
        VLOG("fsg: %s shows %llu (was %llu): the Dock followed the selection\n", g_model.d[display].uuid,
             (unsigned long long)space, (unsigned long long)prev);
        return;
    }
    bool was_open = g_overlay.open;
    bool free_to_act = fsg_overlay_shown(&g_overlay, &g_model, (uint8_t)display, prev, fsg_now_ns());
    g_overlay.closed_now = false;
    VLOG("fsg: %s shows %llu (was %llu)%s\n", g_model.d[display].uuid, (unsigned long long)space,
         (unsigned long long)prev, free_to_act ? "" : ", held");
    overlay_changed(was_open);
    if (g_overlay.open && g_mc_select && fsg_is_fullscreen(&g_model.d[display], prev) &&
        !fsg_is_fullscreen(&g_model.d[display], space)) {
        // Mission Control moved this display to its desktop.
        g_mc_selected[display] = space;
        if (fsg_sls_pointer_display(&g_model) == display) reselect(display, "under the pointer");
    }
    if (free_to_act) decide_and_restore((uint8_t)display);
}

void fsg_engine_rebuild(void) {
    reload(true);
    // A display change ends any transition: start clean rather than wait.
    bool was_open = g_overlay.open;
    memset(&g_overlay, 0, sizeof g_overlay);
    overlay_changed(was_open);
}

static void on_display_change(CGDirectDisplayID id, CGDisplayChangeSummaryFlags flags, void *ctx) {
    (void)id; (void)ctx;
    if (flags & kCGDisplayBeginConfigurationFlag) return;
    fsg_engine_rebuild();
}

bool fsg_engine_start_with(const uint32_t *events, uint8_t n_events) {
    if (!fsg_sls_load()) return false;
    g_events = events; g_n_events = n_events;
    reload(true);
    if (g_model.n == 0) return false;
    bool any = false;
    for (uint8_t i = 0; i < g_n_events; i++) any |= fsg_sls_register(g_events[i], fsg_engine_on_event, NULL);
    CGDisplayRegisterReconfigurationCallback(on_display_change, NULL);
    fsg_sls_on_pointer_display_change(on_pointer_enter);
    if (!fsg_sls_click_tap(on_click)) VLOG("fsg: no click listener: app-window clicks in Mission Control are not guarded\n");
    return any && fsg_sls_attach_run_loop();
}
