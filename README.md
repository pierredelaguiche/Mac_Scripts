# homelab scripts

Pierre's macOS maintenance repository: security auditing, package updating, audio diagnostics, and file organization. All scripts are written for the stock macOS `/bin/bash` 3.2 (no associative arrays, no GNU-only flags) unless noted, and all follow the same philosophy: **read-only or dry-run by default, destructive actions gated behind explicit flags and typed confirmations, everything reversible.**

## Layout

```
.
├── README.md            this file
├── CHANGELOG.md         maintenance history for all scripts
├── scripts/             the tools
│   ├── mac_audit.sh
│   ├── package_updater.sh
│   ├── audio_route.sh
│   ├── photo_organizer.sh
│   ├── bookmark_organizer.py
│   ├── fullscreen_guard.sh
│   ├── fullscreen_guard/      C sources the script builds
│   └── zigzag_cover.user.js   browser userscript (Violentmonkey), not a shell script
└── outputs/             generated reports (gitignored, safe to empty)
    ├── mac_audit_<ts>.md
    └── inventory.json   machine-readable software inventory (latest run)
```

## scripts/mac_audit.sh

Security, non-factory-modification, and disk audit. 15 sections: security posture, software inventory (apps, brew, pip/npm, pkg receipts), unused apps, local AI tools (with CVE version checks), suspicious artifacts, data collectors, TCC permissions, LaunchAgents/Daemons (with malware IOC checks), other persistence (login items, cron, hooks), system modifications (/etc, kexts, system extensions, profiles, users, certificate trust, shell rc files), app extensions and browser extensions, network configuration, outbound connections, disk usage, summary.

```
bash scripts/mac_audit.sh                     # read-only audit
bash scripts/mac_audit.sh --quarantine        # offer to MOVE flagged junk (typed confirmation)
bash scripts/mac_audit.sh --purge-quarantine  # the only deleting mode (second confirmation)
```

Output: colored terminal + text report in `~/.mac_audit/reports/`, Markdown report in `outputs/`. Some checks report more with Full Disk Access granted to Terminal (TCC database) or sudo (`sudo sfltool dumpbtm`, system-level profiles); the script never requires either.

Safety model: default run touches nothing. `--quarantine` only moves, never deletes, and writes a restore map. Root-owned or unclear items are never quarantine-eligible. Non-factory modifications are reported, never reverted — many are deliberate (Touch ID sudo, /etc/hosts dev entries); the report exists so you can vouch for each one.

A weekly scheduled Claude task researches new CVEs and macOS malware IOCs for the software in `outputs/inventory.json` and updates this script's detection lists, logging every change to CHANGELOG.md.

## scripts/package_updater.sh

Runs brew/pip/npm updates only when the connection is judged secure: VPN actually carrying traffic, an SSID listed in `~/.mac_audit/trusted_ssids.txt`, or a wired connection. No sudo. Exit 1 without touching anything if the connection is untrusted. Logs to `~/.mac_audit/logs/`.

## scripts/audio_route.sh

Shows where output audio goes and what adds delay on the way: default output/input device, transport, sample rate and the driver-reported latency (device + stream + safety offset + IO buffer), aggregate and virtual devices, apps that capture and re-play system audio, third-party HAL drivers, and the Bluetooth link (connected devices, RSSI). Ends with a verdict naming the stages that add delay.

```
bash scripts/audio_route.sh                       # read-only diagnosis
bash scripts/audio_route.sh --bt-log              # also scan recent bluetoothd logs for the codec
bash scripts/audio_route.sh --restart-coreaudio   # then offer `sudo killall coreaudiod` (typed confirmation)
```

Tap-based utilities (Vorssaint, EQBar, SoundSource, FineTune) install no driver, so they are found through Core Audio's process list (macOS 14+) and `ps`, not the HAL plug-in folder. The process list also shows whether each one is processing audio right now or just running. A small Swift probe is compiled on first run and cached in `~/.audio_route/` (needs Xcode Command Line Tools). Without it, the script falls back to `system_profiler` and skips latency figures and per-app routing.

## scripts/photo_organizer.sh

GoPro-aware photo/video organizer for `~/Desktop/Photos` (or a given dir). Date + event hybrid layout, chaptered-video and sidecar grouping, checksum-verified duplicate removal, optional EXIF date repair. Dry run by default; every `--apply` writes an undo log that `--undo` replays in reverse. Wants `exiftool` (`brew install exiftool`) for accurate dates.

## scripts/bookmark_organizer.py

Checks, dedupes, and re-clusters a Netscape-format bookmarks export (Python 3, stdlib only). Read-only on the input; writes a new importable HTML plus a Markdown report. Link-check results cached in `~/.bookmark_organizer/` for 30 days.

## scripts/zigzag_cover.user.js

Userscript for Zen/Firefox (install in Violentmonkey: **+ → New**, paste, save, reload zig~zag). Gives macOS Now Playing — and so Vorssaint's notch player — the album cover for tracks played on zig-zag.fm.

zig~zag plays music through an embedded YouTube player, and in Firefox-based browsers the media session of the frame that plays audio wins. zig~zag's own page sets proper metadata (title, artist, album, Discogs cover), but macOS only saw the YouTube iframe's metadata, which has a cover for auto-generated "- Topic" uploads and none for ordinary channel uploads. Vorssaint's own cover lookup can't help: it reads the browser's saved session, which records only the zig~zag page address, not the embedded video.

The script runs in two places. On zig~zag it reads the page's media-session metadata every second and posts it to the YouTube iframe (largest Discogs image first). In the YouTube embed it accepts messages only from zig~zag's origin and re-applies that metadata whenever YouTube resets its own. YouTube embeds on other sites are untouched. Play/pause controls stay with the YouTube player. For debugging, the zig~zag half keeps a status note in `sessionStorage['zigzag-cover-status']`.

## scripts/fullscreen_guard.sh

Keeps displays in native full screen when you work on another one. With "Displays have separate Spaces", choosing something on one display in Mission Control pulls every other display out of full screen onto its desktop. The guard puts those displays back. The display you click into keeps what you picked, so there is one change per display per Mission Control, and only on the one you chose.

```
bash scripts/fullscreen_guard.sh        # build if needed, run until Ctrl-C or the terminal closes
bash scripts/fullscreen_guard.sh -v     # also log each decision
bash scripts/fullscreen_guard.sh -P     # guard the display under the pointer too
bash scripts/fullscreen_guard.sh -M     # keep full screen selected in Mission Control
```

How it works: a small C process (about 40 KB) that waits for WindowServer Space notifications, with no polling. Outside Mission Control, a display that leaves full screen without you is switched straight back. In Mission Control it waits; at your click (a listen-only mouse listener, on only while Mission Control is open, no permission needed) it puts the other displays back. That is the one moment such a switch is drawn: after Mission Control has closed, the Dock ignores it. Clicking a display's empty desktop area in Mission Control is macOS's "cancel" and is left to macOS. A breaker stops it after more than 3 restores of one display within 5 s.

With `-M`, Mission Control keeps each display's full-screen Space selected. Mission Control first selects every full-screen display's desktop; the guard steps the selection back with macOS's own "Move left/right a space" shortcut, so the Dock redraws the outline and preview and makes the switch itself, and they never disagree. The shortcut acts on the display under the pointer: that one goes back at once, any other as the pointer enters it, one never visited at the close. A desktop thumbnail still opens the desktop. Needs those two shortcuts on and Accessibility for the terminal app running the script; the pointer is never moved.

It uses private SkyLight functions, loaded at run time, and checks they exist (`--selftest`) when it builds. The same guard ships in Vorssaint (vorssaint-mod, branch `fullscreen-guard`) as a Settings toggle; run one or the other, not both.

## Conventions

Script state and logs live under `~/.mac_audit/`, `~/.photo_organizer/`, `~/.bookmark_organizer/`, `~/.audio_route/`, `~/.fullscreen_guard/` — not in this repo. `outputs/` holds generated reports only and can be emptied at any time. Every substantive change to a script gets a dated CHANGELOG.md entry with reasoning and sources; safety models are never weakened silently.
