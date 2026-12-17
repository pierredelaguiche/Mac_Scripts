#!/bin/bash
# fullscreen_guard.sh — build and run the full-screen guard (see README.md).
#
#   bash scripts/fullscreen_guard.sh              # build if needed, run until Ctrl-C
#   bash scripts/fullscreen_guard.sh -v           # also log each decision
#   bash scripts/fullscreen_guard.sh -P           # guard the display under the pointer too
#   bash scripts/fullscreen_guard.sh -M           # keep full screen selected in Mission Control
#   bash scripts/fullscreen_guard.sh --build-only
#
# Read-only on files: the only state is the compiled binary in
# ~/.fullscreen_guard/. Needs Xcode Command Line Tools (clang).
set -eu

SRC="$(cd "$(dirname "$0")/fullscreen_guard" && pwd)"
STATE="$HOME/.fullscreen_guard"
BIN="$STATE/fullscreen_guard"

build() {
    mkdir -p "$STATE"
    echo "Building ${BIN}…" >&2
    xcrun clang -Os -flto -std=c11 -Wall -Wextra \
        -I "$SRC/include" "$SRC"/*.c \
        -framework CoreFoundation -framework CoreGraphics -framework ColorSync \
        -Wl,-dead_strip -o "$BIN"
    strip -x "$BIN"
    codesign --force --sign - "$BIN" 2>/dev/null || true
    if ! "$BIN" --selftest; then
        echo "This macOS lacks a WindowServer function the guard needs." >&2
        exit 1
    fi
}

# Rebuild when a source file is newer than the binary.
if [ ! -x "$BIN" ] || [ -n "$(find "$SRC" -newer "$BIN" -type f | head -1)" ]; then build; fi

if [ "${1:-}" = "--build-only" ]; then exit 0; fi

# exec: the guard watches its parent and quits with this terminal.
exec "$BIN" "$@"
