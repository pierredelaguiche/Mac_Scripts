// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
#include "fsg.h"

bool fsg_decide(const struct fsg_model *m, uint8_t display, int pointer_display,
                uint64_t now_ns, struct fsg_restore *out) {
    if (display >= m->n) return false;
    const struct fsg_display *d = &m->d[display];
    if (d->tripped && now_ns - d->tripped_ns < FSG_TRIP_RESET_NS) return false;
    // Pulled from a full-screen Space onto a desktop...
    if (d->last_fullscreen == 0 || d->current == 0) return false;
    if (fsg_is_fullscreen(d, d->current)) return false;
    // ...that full-screen Space still exists (its app did not leave full screen)...
    if (!fsg_is_fullscreen(d, d->last_fullscreen)) return false;
    // ...and the user is not working on this display.
    if (pointer_display == (int)display) return false;
    // Loop guard.
    uint8_t last = (uint8_t)((d->restores_head + FSG_TRIP_COUNT - 1) % FSG_TRIP_COUNT);
    if (d->restores_ns[last] && now_ns - d->restores_ns[last] < FSG_RESTORE_COOLDOWN_NS) return false;
    out->display = display;
    out->from = d->current;
    out->to = d->last_fullscreen;
    return true;
}

void fsg_note_restore(struct fsg_model *m, uint8_t display, uint64_t now_ns) {
    if (display >= m->n) return;
    struct fsg_display *d = &m->d[display];
    // The oldest entry of the ring: if it is recent, this is the
    // FSG_TRIP_COUNT-th restore inside the window and the breaker trips.
    if (d->tripped && now_ns - d->tripped_ns >= FSG_TRIP_RESET_NS) {
        d->tripped = false;               // the pause is over: start counting afresh
        for (uint8_t i = 0; i < FSG_TRIP_COUNT; i++) d->restores_ns[i] = 0;
    }
    uint64_t oldest = d->restores_ns[d->restores_head];
    d->restores_ns[d->restores_head] = now_ns;
    d->restores_head = (uint8_t)((d->restores_head + 1) % FSG_TRIP_COUNT);
    if (oldest && now_ns - oldest < FSG_TRIP_WINDOW_NS) { d->tripped = true; d->tripped_ns = now_ns; }
    if (fsg_is_fullscreen(d, d->last_fullscreen)) {
        d->current = d->last_fullscreen;
        d->last_fullscreen = 0;
    }
}

bool fsg_model_settled(const struct fsg_model *m) {
    for (uint8_t i = 0; i < m->n; i++) {
        const struct fsg_display *d = &m->d[i];
        if (d->last_fullscreen && !fsg_is_fullscreen(d, d->current) && fsg_is_fullscreen(d, d->last_fullscreen))
            return false;
    }
    return true;
}

static void drop_transient(struct fsg_overlay *o, uint8_t i) {
    o->n_transient--;
    o->transient[i] = o->transient[o->n_transient];
    o->transient_ns[i] = o->transient_ns[o->n_transient];
}

void fsg_overlay_prune(struct fsg_overlay *o, const struct fsg_model *m, uint64_t now_ns) {
    for (uint8_t i = o->n_transient; i-- > 0;)
        if (fsg_display_of_space(m, o->transient[i]) >= 0 || now_ns - o->transient_ns[i] >= FSG_TRANSIENT_MAX_NS)
            drop_transient(o, i);
}

void fsg_overlay_created(struct fsg_overlay *o, uint64_t space, uint64_t now_ns) {
    if (o->n_transient < FSG_MAX_TRANSIENT) {
        o->transient[o->n_transient] = space;
        o->transient_ns[o->n_transient++] = now_ns;
    }
    // The second pair of an open Mission Control animates its closing.
    if (o->open) o->closing = true;
}

bool fsg_overlay_destroyed(struct fsg_overlay *o, uint64_t space) {
    bool found = false;
    for (uint8_t i = 0; i < o->n_transient; i++) {
        if (o->transient[i] != space) continue;
        drop_transient(o, i);
        found = true;
        break;
    }
    if (!found || o->n_transient || !o->open || !o->closing) return false;
    o->open = o->closing = false;
    return true;
}

bool fsg_overlay_shown(struct fsg_overlay *o, const struct fsg_model *m, uint8_t display,
                       uint64_t prev, uint64_t now_ns) {
    fsg_overlay_prune(o, m, now_ns);
    if (o->open && now_ns - o->opened_ns >= FSG_OVERLAY_MAX_NS) o->open = o->closing = false;
    if (display < m->n && o->n_transient && !o->open) {
        const struct fsg_display *d = &m->d[display];
        // Full screen giving way to a desktop during a transition: Mission
        // Control opening.
        if (fsg_is_fullscreen(d, prev) && !fsg_is_fullscreen(d, d->current)) {
            o->open = true;
            o->closing = false;
            o->opened_ns = now_ns;
        }
    }
    // Closed without a closing pair: a click on an app window, or during the
    // opening animation. macOS returns displays to full screen only on
    // closing, so one coming back ends it.
    if (o->open && !o->n_transient && display < m->n) {
        const struct fsg_display *d = &m->d[display];
        if ((!fsg_is_fullscreen(d, prev) && fsg_is_fullscreen(d, d->current)) || fsg_model_settled(m)) {
            o->open = o->closing = false;
            o->closed_now = true;
        }
    }
    return !o->open && !o->n_transient;
}

void fsg_overlay_close(struct fsg_overlay *o) {
    if (!o->open) return;
    o->open = o->closing = false;
    o->closed_now = true;
}
