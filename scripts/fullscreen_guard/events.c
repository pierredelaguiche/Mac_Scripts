// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vorssaint
#include "fsg.h"
#include <string.h>

static uint64_t space_id(const unsigned char *p) {
    uint64_t id = 0;
    for (int i = 7; i >= 0; i--) id = (id << 8) | p[i];   // little-endian, alignment-safe
    return id;
}

enum fsg_action fsg_event_decode(uint32_t event, const void *data, size_t len, uint64_t *space) {
    switch (event) {
    case FSG_EV_SPACE_VISIBILITY: {
        if (!data || len < 9) return FSG_STALE;          // unexpected shape: fall back to a rebuild
        const unsigned char *p = data;
        if (p[8] != 1) return FSG_IGNORE;                 // a hide always pairs with a show
        *space = space_id(p);
        return FSG_SHOWN;
    }
    case FSG_EV_SPACE_CREATED:
    case FSG_EV_SPACE_DESTROYED:
        if (!data || len < 8) return FSG_STALE;
        *space = space_id(data);
        return event == FSG_EV_SPACE_CREATED ? FSG_CREATED : FSG_DESTROYED;
    case FSG_EV_SPACES_CHANGED:
        return FSG_STALE;
    default:
        return FSG_IGNORE;
    }
}

int fsg_display_of_space(const struct fsg_model *m, uint64_t space) {
    for (uint8_t i = 0; i < m->n; i++) if (fsg_space_index(&m->d[i], space) >= 0) return i;
    return -1;
}
