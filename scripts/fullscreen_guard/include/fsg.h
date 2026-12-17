// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
//
// Full-screen guard core. Keeps one display from being pulled out of its
// native full-screen Space when the user changes Spaces on another display.
//
// Woken only by WindowServer notifications, never by timers. The model is
// read from the WindowServer once, and again only when displays change or an
// event cannot be applied; between those, events update it in place. A
// restore re-reads the WindowServer first, so a stale model can never cause
// a wrong switch.
#ifndef FSG_H
#define FSG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FSG_MAX_DISPLAYS 8
#define FSG_MAX_SPACES 32
#define FSG_UUID_LEN 40

/// Minimum time between two restores of one display: the loop guard.
#define FSG_RESTORE_COOLDOWN_NS 1000000000ull
/// More than FSG_TRIP_COUNT restores of one display within FSG_TRIP_WINDOW_NS
/// mean the guard is fighting macOS: the breaker trips and the guard leaves
/// that display alone for FSG_TRIP_RESET_NS. Ordinary use, even repeated,
/// stays below it: a fight restores about once a second (the cooldown),
/// while a person repeating the trigger spaces restores 2 s or more apart.
#define FSG_TRIP_COUNT 3
#define FSG_TRIP_WINDOW_NS 5000000000ull
#define FSG_TRIP_RESET_NS 30000000000ull
/// Transition Spaces tracked at once (macOS uses a pair per animation).
#define FSG_MAX_TRANSIENT 8
/// A transition Space lives well under a second. One older than this was a
/// real Space announced before it joined a display's list, or a missed
/// destroy: it is dropped, so it can never hold the guard off.
#define FSG_TRANSIENT_MAX_NS 3000000000ull
/// Mission Control open longer than this is assumed missed, and forgotten.
#define FSG_OVERLAY_MAX_NS 60000000000ull

struct fsg_display {
    char uuid[FSG_UUID_LEN];          // "Main" for the main display, as Spaces reports it
    uint64_t spaces[FSG_MAX_SPACES];
    uint8_t n_spaces;
    uint64_t fullscreen_mask;         // bit i: spaces[i] is a native full-screen Space (type 4)
    uint64_t current;                 // 0 when unknown
    uint64_t last_fullscreen;         // full-screen Space shown just before `current`, 0 if none
    uint64_t restores_ns[FSG_TRIP_COUNT];  // ring of recent restore times
    uint8_t restores_head;
    bool tripped;
    uint64_t tripped_ns;              // when the breaker tripped
};

struct fsg_model {
    struct fsg_display d[FSG_MAX_DISPLAYS];
    uint8_t n;
    uint32_t generation;              // bumps on every rebuild
};

struct fsg_restore {
    uint8_t display;
    uint64_t from;                    // desktop the display was pulled to
    uint64_t to;                      // full-screen Space to put back
};

/// Mission Control, as seen through Spaces (measured on macOS 27). Opening it
/// creates a pair of transition Spaces that belong to no display; while they
/// exist, every display in full screen switches to its desktop; then they go.
/// Closing it creates a second pair; the displays return; that pair goes. The
/// guard must not act in between: those desktops are Mission Control's, and
/// switching a display back while it is open changes where the click lands.
struct fsg_overlay {
    uint64_t transient[FSG_MAX_TRANSIENT];   // live transition Spaces
    uint64_t transient_ns[FSG_MAX_TRANSIENT];
    uint8_t n_transient;
    bool open;                               // Mission Control is up
    bool closing;                            // the click: a transition began while open
    bool closed_now;                         // set when a shown event ended it; the caller clears
    uint64_t opened_ns;
};

/// One display's state as read from the WindowServer, the input to fsg_model_load.
struct fsg_display_read {
    char uuid[FSG_UUID_LEN];
    uint64_t spaces[FSG_MAX_SPACES];
    uint8_t n_spaces;
    uint64_t fullscreen_mask;
    uint64_t current;
};

// ---- Pure core (no system calls; unit-tested) --------------------------

/// Replaces the model with a fresh read, carrying over per-display history
/// (last full-screen Space, breaker) for displays that are still present.
void fsg_model_load(struct fsg_model *m, const struct fsg_display_read *reads, uint8_t n);

/// Applies "display `display` now shows `space`". Returns false when the
/// Space is unknown to the model, which asks the caller to rebuild.
bool fsg_model_apply_current(struct fsg_model *m, uint8_t display, uint64_t space);

/// The decision rule. `pointer_display` is the index of the display under the
/// pointer, or -1. Returns true and fills `out` when `display` should go back.
bool fsg_decide(const struct fsg_model *m, uint8_t display, int pointer_display,
                uint64_t now_ns, struct fsg_restore *out);

/// Records a restore for the loop guard and breaker.
void fsg_note_restore(struct fsg_model *m, uint8_t display, uint64_t now_ns);

/// A transition Space appeared (one in no display's list).
void fsg_overlay_created(struct fsg_overlay *o, uint64_t space, uint64_t now_ns);
/// Drops tracked Spaces that turned out real (now in a display's list) or
/// outlived any transition.
void fsg_overlay_prune(struct fsg_overlay *o, const struct fsg_model *m, uint64_t now_ns);
/// A Space went away. True when that closed Mission Control. Displays are
/// put back earlier, at the click.
bool fsg_overlay_destroyed(struct fsg_overlay *o, uint64_t space);
/// Display `display` went from `prev` to its current Space. True when the
/// guard may decide on it now; false while Mission Control or a transition
/// owns the displays.
bool fsg_overlay_shown(struct fsg_overlay *o, const struct fsg_model *m, uint8_t display,
                       uint64_t prev, uint64_t now_ns);
/// Mission Control closed without a closing animation (a click on an app
/// window ends it that way): the caller saw the Dock's overlay go away.
void fsg_overlay_close(struct fsg_overlay *o);
/// No display waits to go back to full screen.
bool fsg_model_settled(const struct fsg_model *m);

bool fsg_is_fullscreen(const struct fsg_display *d, uint64_t space);
int fsg_space_index(const struct fsg_display *d, uint64_t space);
/// Presses of "Move right a space" (positive) or "left" (negative) that take
/// Mission Control's selection on `d` from `from` to `to`; 0 when either is
/// not on `d`. Mission Control's Spaces bar follows the display's list order.
int fsg_space_steps(const struct fsg_display *d, uint64_t from, uint64_t to);

// ---- WindowServer events (events.c, pure) ------------------------------

/// SkyLight notification IDs, measured on macOS 27 with an event logger
/// (not kept in the repo). Payloads are 12 bytes:
/// a little-endian Space id (8 bytes), a flag byte, 3 bytes of padding.
enum {
    FSG_EV_SPACE_CREATED = 1327,     // flag unused; includes transient transition Spaces
    FSG_EV_SPACE_DESTROYED = 1328,
    FSG_EV_SPACE_VISIBILITY = 1329,  // flag 1: shown on its display, 0: hidden
    FSG_EV_SPACES_CHANGED = 1508,    // no payload: layout changed
};

enum fsg_action {
    FSG_IGNORE,       // nothing to do
    FSG_SHOWN,        // `space` is now showing on its display: O(1) update, then decide
    FSG_STALE,        // the Space list changed: rebuild before the next decision
    FSG_CREATED,      // `space` was created (the list changed too)
    FSG_DESTROYED,    // `space` was destroyed (the list changed too)
};

/// Turns a raw notification into what the engine does with it.
enum fsg_action fsg_event_decode(uint32_t event, const void *data, size_t len, uint64_t *space);

/// Index of the display whose Space list holds `space`, or -1.
int fsg_display_of_space(const struct fsg_model *m, uint64_t space);

// ---- WindowServer side (sls.c) -----------------------------------------

/// Resolves the private SkyLight functions. False when any is missing: the
/// guard then stays off rather than guessing.
bool fsg_sls_load(void);
/// Full read of every display's Spaces. Returns the number of displays read.
uint8_t fsg_sls_read(struct fsg_display_read *out, uint8_t cap);
/// Shows `to` on the display, hides `from`. Returns true on success.
bool fsg_sls_set_current(const char *uuid, uint64_t from, uint64_t to);
/// Listens, read-only, for clicks: `on_click` runs on a press and release in
/// place. Off until `fsg_sls_click_watch(true)`. False when macOS refuses it.
bool fsg_sls_click_tap(void (*on_click)(void));
/// With the tap on, `on_enter` runs when the pointer moves onto another display.
void fsg_sls_on_pointer_display_change(void (*on_enter)(void));
void fsg_sls_click_watch(bool on);
/// Reads the "Move left/right a space" shortcuts from the user's settings.
/// False when either is off, or this process may not post keys.
bool fsg_sls_space_keys_load(void);
/// Presses "Move right a space" `steps` times (left when negative). The Dock
/// acts on the display under the pointer; in Mission Control it moves that
/// display's selection, and the Dock draws and later makes the switch itself.
void fsg_sls_press_space_keys(int steps);
/// True while the Dock's Mission Control overlay is on screen. Asked only
/// while Mission Control is believed open, on a layout event.
bool fsg_sls_dock_overlay_visible(void);
/// Index into `m` of the display under the pointer, or -1.
int fsg_sls_pointer_display(const struct fsg_model *m);
/// Registers `cb` for WindowServer event `event`. Returns true on success.
bool fsg_sls_register(uint32_t event, void (*cb)(uint32_t, void *, size_t, void *), void *ctx);
uint64_t fsg_now_ns(void);
/// Lets the current thread's run loop receive WindowServer notifications
/// without AppKit. Call before running the run loop.
bool fsg_sls_attach_run_loop(void);

// ---- Engine (engine.c): glues the two halves ---------------------------

/// Reads the WindowServer, builds the model, registers for `events`.
/// False when SkyLight is missing or no event could be registered.
bool fsg_engine_start_with(const uint32_t *events, uint8_t n_events);
/// Called from a WindowServer notification. Updates the model, decides and,
/// after re-reading the WindowServer, restores.
void fsg_engine_on_event(uint32_t event, void *data, size_t len, void *ctx);
/// Called when displays are added, removed or reconfigured.
void fsg_engine_rebuild(void);
/// Logs each restore decision to stderr.
void fsg_engine_set_verbose(bool on);
/// On (default): leave the display under the pointer alone, so the user can
/// leave full screen there. Off: guard every display.
void fsg_engine_set_respect_pointer(bool on);
/// On: in Mission Control, put each display's selection back on the
/// full-screen Space it was showing, through the Dock's own Move-a-Space
/// shortcut, on the display under the pointer and on each display the pointer
/// enters. False when the shortcuts are off or keys may not be posted.
bool fsg_engine_set_mission_control_select(bool on);

#endif
