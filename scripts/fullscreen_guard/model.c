// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
#include "fsg.h"
#include <string.h>

int fsg_space_index(const struct fsg_display *d, uint64_t space) {
    for (uint8_t i = 0; i < d->n_spaces; i++) if (d->spaces[i] == space) return i;
    return -1;
}

bool fsg_is_fullscreen(const struct fsg_display *d, uint64_t space) {
    int i = fsg_space_index(d, space);
    return i >= 0 && (d->fullscreen_mask >> i) & 1;
}

void fsg_model_load(struct fsg_model *m, const struct fsg_display_read *reads, uint8_t n) {
    struct fsg_model old = *m;
    memset(m, 0, sizeof *m);
    m->generation = old.generation + 1;
    m->n = n > FSG_MAX_DISPLAYS ? FSG_MAX_DISPLAYS : n;
    for (uint8_t i = 0; i < m->n; i++) {
        struct fsg_display *d = &m->d[i];
        const struct fsg_display_read *r = &reads[i];
        memcpy(d->uuid, r->uuid, FSG_UUID_LEN);
        d->uuid[FSG_UUID_LEN - 1] = 0;
        d->n_spaces = r->n_spaces > FSG_MAX_SPACES ? FSG_MAX_SPACES : r->n_spaces;
        memcpy(d->spaces, r->spaces, sizeof(uint64_t) * d->n_spaces);
        d->fullscreen_mask = r->fullscreen_mask;
        d->current = r->current;
        // Carry history for a display still present: its last full-screen
        // Space, recent restores and breaker. fsg_engine_rebuild clears the
        // breaker when displays are reconfigured.
        for (uint8_t j = 0; j < old.n; j++) {
            if (strcmp(old.d[j].uuid, d->uuid) != 0) continue;
            const struct fsg_display *o = &old.d[j];
            if (fsg_is_fullscreen(o, o->current)) d->last_fullscreen = o->current;
            else d->last_fullscreen = o->last_fullscreen;
            if (fsg_is_fullscreen(d, d->current)) d->last_fullscreen = 0;
            memcpy(d->restores_ns, o->restores_ns, sizeof d->restores_ns);
            d->restores_head = o->restores_head;
            d->tripped = o->tripped;
            d->tripped_ns = o->tripped_ns;
            break;
        }
    }
}

bool fsg_model_apply_current(struct fsg_model *m, uint8_t display, uint64_t space) {
    if (display >= m->n) return false;
    struct fsg_display *d = &m->d[display];
    if (fsg_space_index(d, space) < 0) return false;
    if (d->current == space) return true;
    if (fsg_is_fullscreen(d, d->current)) d->last_fullscreen = d->current;
    if (fsg_is_fullscreen(d, space)) d->last_fullscreen = 0;
    d->current = space;
    return true;
}

int fsg_space_steps(const struct fsg_display *d, uint64_t from, uint64_t to) {
    int a = fsg_space_index(d, from), b = fsg_space_index(d, to);
    return a < 0 || b < 0 ? 0 : b - a;
}
