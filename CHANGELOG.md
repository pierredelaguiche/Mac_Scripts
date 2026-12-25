# CHANGELOG

## 2026-12-17 — fullscreen_guard.sh: keep full screen selected in Mission Control (`-M`)

Goal: Mission Control should outline the Space each display actually shows, so closing it returns there and a desktop thumbnail still selects the desktop.

- **Measured:** the outline follows the Dock's own move of each full-screen display to its desktop, about 0.6 s after opening. A switch made by the guard itself during Mission Control moved the outline but not the preview, and at the click left the screen and the WindowServer disagreeing (desktop menu bar over a full-screen app).
- **Fix:** press macOS's "Move left/right a space" shortcut instead, read from `com.apple.symbolichotkeys` (IDs 79, 81). In Mission Control it moves the Dock's selection, and the Dock draws it and makes the switch.
- **Limit:** the shortcut acts on the display under the pointer; a key event's location is ignored. Moving the pointer to other displays worked but broke while the mouse was in use, so displays are re-selected as the pointer enters them, and one never visited goes back at the close as before.
- Keys are pressed only while the Dock's Mission Control window is on screen, so a quick close can never turn a press into a real switch. Same sources as Vorssaint's guard; its C tests run there (104 checks).

## 2026-12-15 — fullscreen_guard.sh: new script

Goal: with separate Spaces per display, stop Mission Control (and switches on one display) from pulling the other displays out of full screen. The script only builds and runs; its one piece of state is the binary in `~/.fullscreen_guard/`.

- **Measured, not guessed:** an event logger on SkyLight's notification port showed Mission Control opening with a pair of transition Spaces that belong to no display, every full-screen display then switching to its desktop, and the close coming either as a second pair (desktop or full-screen click) or as the Dock's overlay window leaving (app-window click).
- **Why act at the click:** a WindowServer switch made after Mission Control closes is recorded but not drawn, and the Dock pulls the display out again on its next animation. Bringing the full-screen app forward so the Dock switches it did not help either. A switch made at the click, before the Dock draws the close, is drawn. So the guard listens for clicks (listen-only, only while Mission Control is open) and acts once.
- **Dropped:** taking a display to its desktop when its empty desktop area is clicked. macOS treats that click as cancel, and neither a direct switch nor activating a window there took effect afterwards.
- Same sources as Vorssaint's full-screen guard (vorssaint-mod, branch `fullscreen-guard`), where its C tests run (99 checks).

## 2026-12-10 — zigzag_cover.user.js: new userscript

Goal: show the album cover in Vorssaint's notch player when music plays on zig-zag.fm in Zen. Runs only on zig~zag and inside YouTube embeds that zig~zag sends messages to; changes nothing else.

- **Diagnosis:** Now Playing (read via MediaRemote's `MRNowPlayingRequest`) showed the YouTube iframe's metadata, e.g. "… (Official Music Video)" / "BingCrosbyVEVO" with no artwork, while zig~zag's top-level `navigator.mediaSession.metadata` held the real title, artist, album and Discogs artwork. A "- Topic" upload did send artwork, which is why covers appeared only for some tracks.
- **Why not Vorssaint's lookup:** it matches the playing title against YouTube tabs in `sessionstore-backups/recovery.jsonlz4`. The zig~zag entry has no record of the embedded frame, so there is no video ID to find. Separately, normal YouTube tabs can take up to ~15 s (the session save interval) before their cover appears.
- **Fix:** the top frame forwards its metadata to the embed with `postMessage`; the embed (origin-checked) sets it on its own media session and re-applies it each second. `@inject-into auto` so it works as a page or content script.
- Verified in Zen: Now Playing showed "It's Beginning To Look Like Christmas" / Bing Crosby / Merry Christmas with artwork, and the cover appeared in Vorssaint.

## 2026-12-04 — audio_route.sh: new script

Goal: find what adds delay between an app and the (Bluetooth) headphones. The script is read-only, except for the optional `--restart-coreaudio`, which runs `sudo killall coreaudiod` only after you type a confirmation. Its only state is the cached compiled probe in `~/.audio_route/`.

- **Why a Swift probe:** neither `system_profiler` nor any other stock CLI reports device latency, aggregate sub-devices or which processes are sending audio where. The probe reads these from the CoreAudio HAL. The macOS 14+ selectors (process object list, process taps) are given as four-char codes, so the probe compiles against any SDK and degrades on older systems.
- **Why process detection instead of a driver check:** EQBar asks for System Audio Recording, i.e. a process tap (https://github.com/ZephyrSai/EQBar/releases). Vorssaint's mixer works with no audio driver (https://github.com/vorssaint/vorssaint-utils). Neither shows up in `/Library/Audio/Plug-Ins/HAL`. They are matched by name or bundle ID in the Core Audio process list, which also shows whether each one is processing input or output right now, with `ps` as a fallback.
- **Verdict:** separates the Bluetooth floor (codec and radio buffer, nothing on the Mac removes it) from stages the Mac adds: stacked capture/re-play apps, an aggregate default output, a Bluetooth mic forcing call mode (HFP), and weak RSSI.
- Not yet run on hardware when written: the bash logic was tested against mocked `system_profiler` output, but the Swift probe was not compiled.

## 2026-09-23 — mac_audit.sh: root / Library / user coverage

Goal: go beyond the invoking user's view and cover the root filesystem, both Library domains, and every account. Safety model unchanged. The default run is still read-only, nothing new is ever auto-removed, and every new finding goes to the review or informational lists. The one new quarantine-eligible class is regenerable caches (orphaned saved window state, Xcode DerivedData/DeviceSupport, simulator caches, npm/pip/gradle caches).

### Bugs fixed
- **Section 8 IOC hits never reached the summary.** The LaunchAgent loop ran as `find | grep | while` (a subshell), so the SHub "Reaper" and AdLoad hits were appended to a throwaway copy of `REVIEW_ONLY`. This is the same class of bug that was fixed in section 3 in 2026-07. The loop now uses process substitution.
- **TCC read the wrong database.** Full Disk Access, Accessibility, Screen Recording and Input Monitoring grants live in the *system* TCC.db, and the old code only read the user one. Both are read now. The readability test was also `[ -r ]`, which is always true under TCC. It now does a real read.
- **Login/Logout hooks were invisible.** They're written into root's `com.apple.loginwindow` domain, and the check read the user's domain. It now reads the plist files directly.
- **Markdown fences broke** when a section's first `log` ran inside a piped subshell. The fence is now opened in `section()`.
- **Exposed listening ports** were logged but never added to the summary.
- `com.apple.*`-named plists in third-party launchd dirs were skipped outright, which hid Apple-name masquerading. They're now checked by signature.

### New checks
- **Posture:** authenticated root (sealed system volume), XProtect version and age, Software Update auto-install keys, auto-login and `/etc/kcpassword`, guest account, screen lock, Lockdown Mode, `DYLD_INSERT_LIBRARIES` in launchd.
- **Launchd:** program signature, missing programs, interpreter-wrapped payloads, inline curl/base64/eval, DYLD injection, programs running from hidden/temp/shared paths, and **privilege escalation** (a root LaunchDaemon whose plist, program or program folder is writable by non-root). Under sudo, other users' and root's LaunchAgents are included.
- **Persistence:** non-factory periodic scripts and `*.local` hooks, authorization plugins, DirectoryServices/PAM plug-ins. Under sudo: `sfltool dumpbtm` (non-Apple items) and all crontabs.
- **System:** `/etc/zshenv` etc. scanned for injected commands, PATH hijack (`.` or world-writable dirs before /usr/bin), MDM enrollment. Under sudo: sudoers NOPASSWD rules.
- **New section, root & privilege surface:** non-factory entries at `/`, SUID/SGID binaries outside SIP paths, `/Library/PrivilegedHelperTools` (signature, orphaned helpers, writability), world-writable paths in /Library, /usr/local and /opt. Under sudo: `/var/root`.
- **New section, user accounts & home:** UID-0 clones, UID<500 accounts with login shells, remote logins from wtmp, home permissions, SSH (authorized_keys fingerprints, unencrypted or loose-permission private keys, ssh config command execution), plaintext credential files and their modes, items in home not owned by you. Under sudo: other users' SSH keys and rc files.
- **Suspicious artifacts:** hidden dot-entries in both Library domains, /Users/Shared contents, executables staged in /tmp, /var/tmp and $TMPDIR.
- **New section, Library leftovers:** orphaned ~/Library/Containers, Application Scripts, Saved Application State and Preferences. Matching is by bundle ID against installed apps and their nested helpers/extensions, with Spotlight as a fallback.
- **Extensions:** more plug-in dirs (Frameworks, Filesystems, Screen Savers, CoreMediaIO DAL, Scripting Additions, DriverExtensions, …).
- **Network:** Remote Apple Events, Remote Management (ARD), Internet Sharing, Printer Sharing, firewall block-all / allow-signed / per-app rules.
- **Disk:** Data volume usage, local snapshots, swap, ~/Library and /Library breakdowns (full breakdown only with FDA, to avoid TCC prompts), regenerable developer caches, big data folders (simulators, iOS backups, model stores), files >1 GB.

### Privilege handling
- `sudo bash scripts/mac_audit.sh` is supported. It resolves the invoking user's home, runs user-context commands via `sudo -u`, chowns every report back on exit, and refuses `--quarantine`.
- The header shows the privilege level and Full Disk Access state.

### Compatibility
- Still stock `/bin/bash` 3.2: no associative arrays, no `case` inside `$(…)` (3.2 mis-parses it), `set -u`-safe array use, and BSD `stat`/`find`. `find | xargs du` was replaced with `find -exec du {} +` because BSD xargs runs `du` on `.` when its input is empty.
