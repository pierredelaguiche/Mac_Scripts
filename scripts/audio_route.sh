#!/bin/bash
#
# audio_route.sh
#
# Usage (from projects/mac-scripts/scripts):
#   bash audio_route.sh                       # read-only diagnosis
#   bash audio_route.sh --bt-log              # also scan recent bluetoothd logs for the codec
#   bash audio_route.sh --restart-coreaudio   # diagnose, then offer `sudo killall coreaudiod`
#
# Shows where output audio goes and what adds delay on the way:
#   - default output/input device, transport, sample rate and the latency the
#     driver reports (device + stream + safety offset + IO buffer)
#   - aggregate / multi-output / virtual devices in the path
#   - apps that capture and re-play system audio. Tap-based apps (Vorssaint,
#     EQBar, SoundSource, FineTune ...) install no driver, so they are found
#     through Core Audio's process list (macOS 14+) and `ps`, not the HAL folder
#   - third-party HAL drivers (eqMac, BlackHole, Loopback, Background Music ...)
#   - the Bluetooth link (connected devices, RSSI; codec via --bt-log)
#   - a verdict naming the stages that add delay
#
# Read-only by default. The only thing written is a compiled CoreAudio probe
# cached in ~/.audio_route/ (needs Xcode Command Line Tools; without them the
# script falls back to system_profiler and skips latency figures and per-app
# routing). --restart-coreaudio is the only action with side effects and it
# asks for a typed confirmation before running sudo.
#
# Stock /bin/bash 3.2: no associative arrays, no `case` inside $(...).
#
# Exit codes:
#   0 = ran
#   1 = bad option

set -u

STATE_DIR="$HOME/.audio_route"
PROBE=""
PROBE_OUT=""
PS_INTERCEPTORS=""
HAL_LIST=""
BT_RSSI=""

# Capture / EQ / routing utilities that put an extra buffer in the output path.
INTERCEPTOR_RE='vorssaint|eqbar|eqmac|soundsource|finetune|soundmaxx?|background ?music|eqer|audiosteer|sonarworks|soundid|krisp|loopback|audio ?hijack|blackhole|airfoil|boom ?3d'

if [ -t 1 ]; then BOLD=$(printf '\033[1m'); RESET=$(printf '\033[0m'); else BOLD=""; RESET=""; fi

section() {
    printf '\n%s== %s ==%s\n' "$BOLD" "$1" "$RESET"
}

# run_step SECONDS CMD...  -- hard time limit (macOS has no `timeout`).
run_step() {
    local secs=$1; shift
    perl -e 'alarm shift; exec @ARGV or die "exec failed: $!\n"' "$secs" "$@" </dev/null
}

# flag KEY -> every value the probe/fallback emitted as "FLAG KEY=value"
flag() {
    printf '%s\n' "$PROBE_OUT" | sed -n "s/^FLAG $1=//p"
}

count_lines() {
    printf '%s\n' "$1" | grep -c .
}

# ---------------------------------------------------------------------------
# CoreAudio probe (Swift, compiled once and cached)
# ---------------------------------------------------------------------------
write_probe_src() {
    cat > "$1" <<'SWIFT'
import Foundation
import CoreAudio
import AppKit

func fcc(_ s: String) -> UInt32 {
    return s.utf8.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
}

func fccString(_ v: UInt32) -> String {
    let bytes: [UInt8] = [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: v >> UInt32($0)) }
    if bytes.allSatisfy({ $0 >= 32 && $0 < 127 }), let s = String(bytes: bytes, encoding: .ascii) {
        return s
    }
    return String(v)
}

let SYS = AudioObjectID(kAudioObjectSystemObject)
let GLOBAL = kAudioObjectPropertyScopeGlobal
let OUTPUT = kAudioObjectPropertyScopeOutput
let INPUT = kAudioObjectPropertyScopeInput

// macOS 14+ selectors, given as four-char codes so this compiles on any SDK.
// On older systems the properties are simply absent.
let selProcessList = fcc("prs#")  // kAudioHardwarePropertyProcessObjectList
let selTapList     = fcc("tps#")  // kAudioHardwarePropertyTapList
let selAggTapList  = fcc("tap#")  // kAudioAggregateDevicePropertyTapList
let selProcPID     = fcc("ppid")  // kAudioProcessPropertyPID
let selProcBundle  = fcc("pbid")  // kAudioProcessPropertyBundleID
let selProcDevices = fcc("pdv#")  // kAudioProcessPropertyDevices
let selProcRunIn   = fcc("piri")  // kAudioProcessPropertyIsRunningInput
let selProcRunOut  = fcc("piro")  // kAudioProcessPropertyIsRunningOutput

let interceptorPatterns = [
    "vorssaint", "eqbar", "eqmac", "soundsource", "finetune", "soundmax",
    "background music", "backgroundmusic", "eqer", "audiosteer", "sonarworks",
    "soundid", "krisp", "loopback", "audio hijack", "audiohijack", "blackhole",
    "airfoil", "boom 3d", "boom3d",
]

func address(_ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope) -> AudioObjectPropertyAddress {
    return AudioObjectPropertyAddress(mSelector: sel, mScope: scope, mElement: kAudioObjectPropertyElementMain)
}

func scalar<T>(_ obj: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope, _ initial: T) -> T? {
    var a = address(sel, scope)
    guard AudioObjectHasProperty(obj, &a) else { return nil }
    var value = initial
    var size = UInt32(MemoryLayout<T>.size)
    let err = AudioObjectGetPropertyData(obj, &a, 0, nil, &size, &value)
    return err == noErr ? value : nil
}

func u32(_ obj: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope = GLOBAL) -> UInt32? {
    return scalar(obj, sel, scope, UInt32(0))
}

func f64(_ obj: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope = GLOBAL) -> Float64? {
    return scalar(obj, sel, scope, Float64(0))
}

func string(_ obj: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope = GLOBAL) -> String? {
    var a = address(sel, scope)
    guard AudioObjectHasProperty(obj, &a) else { return nil }
    var value: Unmanaged<CFString>? = nil
    var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
    let err = AudioObjectGetPropertyData(obj, &a, 0, nil, &size, &value)
    guard err == noErr, let v = value else { return nil }
    return v.takeRetainedValue() as String
}

func idList(_ obj: AudioObjectID, _ sel: AudioObjectPropertySelector, _ scope: AudioObjectPropertyScope = GLOBAL) -> [AudioObjectID] {
    var a = address(sel, scope)
    guard AudioObjectHasProperty(obj, &a) else { return [] }
    var size: UInt32 = 0
    guard AudioObjectGetPropertyDataSize(obj, &a, 0, nil, &size) == noErr, size > 0 else { return [] }
    let stride = MemoryLayout<AudioObjectID>.size
    var list = [AudioObjectID](repeating: 0, count: Int(size) / stride)
    guard AudioObjectGetPropertyData(obj, &a, 0, nil, &size, &list) == noErr else { return [] }
    return Array(list.prefix(Int(size) / stride))
}

func flag(_ key: String, _ value: String) {
    print("FLAG \(key)=\(value)")
}

func deviceName(_ d: AudioObjectID) -> String {
    return string(d, kAudioObjectPropertyName) ?? "device \(d)"
}

func rawTransport(_ d: AudioObjectID) -> String {
    guard let t = u32(d, kAudioDevicePropertyTransportType) else { return "" }
    return fccString(t)
}

func transportName(_ d: AudioObjectID) -> String {
    let raw = rawTransport(d)
    switch raw {
    case "bltn": return "Built-in"
    case "blue": return "Bluetooth"
    case "blea": return "Bluetooth LE"
    case "grup": return "Aggregate"
    case "fgrp": return "Auto-aggregate"
    case "virt": return "Virtual"
    case "usb ": return "USB"
    case "airp": return "AirPlay"
    case "hdmi": return "HDMI"
    case "dprt": return "DisplayPort"
    case "thun": return "Thunderbolt"
    case "pci ": return "PCI"
    case "1394": return "FireWire"
    case "eavb": return "AVB"
    case "", "0": return "Unknown"
    default: return "'\(raw)'"
    }
}

func isAggregate(_ d: AudioObjectID) -> Bool {
    let raw = rawTransport(d)
    return raw == "grup" || raw == "fgrp"
}

struct Latency {
    let sampleRate: Double
    let device: UInt32
    let stream: UInt32
    let safety: UInt32
    let buffer: UInt32
    var frames: UInt32 { return device &+ stream &+ safety &+ buffer }
    var ms: Double { return sampleRate > 0 ? Double(frames) / sampleRate * 1000.0 : 0 }
}

func latency(_ d: AudioObjectID) -> Latency {
    let sr = f64(d, kAudioDevicePropertyNominalSampleRate) ?? 0
    let dev = u32(d, kAudioDevicePropertyLatency, OUTPUT) ?? 0
    let saf = u32(d, kAudioDevicePropertySafetyOffset, OUTPUT) ?? 0
    let buf = u32(d, kAudioDevicePropertyBufferFrameSize, OUTPUT) ?? u32(d, kAudioDevicePropertyBufferFrameSize) ?? 0
    let streams = idList(d, kAudioDevicePropertyStreams, OUTPUT)
    let st = streams.first.flatMap { u32($0, kAudioStreamPropertyLatency) } ?? 0
    return Latency(sampleRate: sr, device: dev, stream: st, safety: saf, buffer: buf)
}

func fmtMs(_ x: Double) -> String {
    return String(format: "%.1f ms", x)
}

func describe(_ d: AudioObjectID, _ ind: String, depth: Int = 0) {
    let l = latency(d)
    print("\(ind)\(deviceName(d))  [\(transportName(d))]  \(Int(l.sampleRate)) Hz")
    print("\(ind)  reported output latency: \(fmtMs(l.ms))  (frames: device \(l.device) + stream \(l.stream) + safety \(l.safety) + IO buffer \(l.buffer))")
    if isAggregate(d) && depth < 2 {
        let subs = idList(d, kAudioAggregateDevicePropertyActiveSubDeviceList)
        print("\(ind)  aggregate of \(subs.count) active sub-device(s):")
        for s in subs { describe(s, ind + "    ", depth: depth + 1) }
        let taps = idList(d, selAggTapList)
        if !taps.isEmpty { print("\(ind)  process taps feeding it: \(taps.count)") }
    }
}

// --- Default devices --------------------------------------------------------
let defaultOut: AudioObjectID = scalar(SYS, kAudioHardwarePropertyDefaultOutputDevice, GLOBAL, AudioObjectID(0)) ?? 0
let alertOut: AudioObjectID = scalar(SYS, kAudioHardwarePropertyDefaultSystemOutputDevice, GLOBAL, AudioObjectID(0)) ?? 0
let defaultIn: AudioObjectID = scalar(SYS, kAudioHardwarePropertyDefaultInputDevice, GLOBAL, AudioObjectID(0)) ?? 0

print("@@ Default output")
if defaultOut == 0 {
    print("  (none)")
} else {
    describe(defaultOut, "  ")
    flag("default_name", deviceName(defaultOut))
    flag("default_transport", transportName(defaultOut))
    flag("default_latency_ms", String(Int(latency(defaultOut).ms.rounded())))
    if isAggregate(defaultOut) { flag("default_is_aggregate", "1") }
}
if alertOut != 0 && alertOut != defaultOut {
    print("  alerts / sound effects go to: \(deviceName(alertOut))  [\(transportName(alertOut))]")
}

print("@@ Default input")
if defaultIn == 0 {
    print("  (none)")
} else {
    let t = transportName(defaultIn)
    print("  \(deviceName(defaultIn))  [\(t)]")
    if t.hasPrefix("Bluetooth") { flag("input_bluetooth", "1") }
}

// --- All output devices -----------------------------------------------------
print("@@ Output devices (* = default)")
for d in idList(SYS, kAudioHardwarePropertyDevices) where !idList(d, kAudioDevicePropertyStreams, OUTPUT).isEmpty {
    let hidden = (u32(d, kAudioDevicePropertyIsHidden) ?? 0) != 0
    let t = transportName(d)
    let mark = d == defaultOut ? "*" : " "
    print("  \(mark) \(deviceName(d))  [\(t)]\(hidden ? "  (hidden)" : "")")
    if t == "Virtual" && d != defaultOut { flag("virtual_device", deviceName(d)) }
    if isAggregate(d) && d != defaultOut { flag("aggregate_device", deviceName(d)) }
}

// --- Processes using audio (macOS 14+) ---------------------------------------
print("@@ Apps using audio right now (Core Audio process list)")
let procs = idList(SYS, selProcessList)
if procs.isEmpty {
    print("  (not available: needs macOS 14 or later)")
} else {
    flag("proc_list", "1")
    var shown = 0
    for p in procs {
        let pid = scalar(p, selProcPID, GLOBAL, pid_t(0)) ?? 0
        let bundle = string(p, selProcBundle) ?? ""
        let runIn = (u32(p, selProcRunIn) ?? 0) != 0
        let runOut = (u32(p, selProcRunOut) ?? 0) != 0
        let appName = pid > 0 ? NSRunningApplication(processIdentifier: pid)?.localizedName : nil
        let label = appName ?? (bundle.isEmpty ? "pid \(pid)" : bundle)
        let haystack = (label + " " + bundle).lowercased()
        let isInterceptor = interceptorPatterns.contains { haystack.contains($0) }
        if !(runIn || runOut) && !isInterceptor { continue }

        var line = "  \(label) (pid \(pid))"
        if runOut {
            let outs = idList(p, selProcDevices, OUTPUT).map(deviceName)
            line += "  OUT -> \(outs.isEmpty ? "?" : outs.joined(separator: ", "))"
        }
        if runIn {
            let ins = idList(p, selProcDevices, INPUT).map(deviceName)
            line += "  IN <- \(ins.isEmpty ? "?" : ins.joined(separator: ", "))"
        }
        if !(runIn || runOut) { line += "  idle" }
        if isInterceptor { line += "  [captures/re-plays audio]" }
        print(line)
        shown += 1
        if isInterceptor { flag("interceptor", "\(label)|\(runIn ? 1 : 0)|\(runOut ? 1 : 0)") }
    }
    if shown == 0 { print("  nothing is playing or recording") }
}

let taps = idList(SYS, selTapList)
print("  process taps visible to this tool: \(taps.count) (private taps owned by other apps are usually hidden)")
SWIFT
}

build_probe() {
    PROBE=""
    if ! xcode-select -p >/dev/null 2>&1 || ! xcrun --find swiftc >/dev/null 2>&1; then
        echo "Note: swiftc not found (xcode-select --install). Falling back to system_profiler:"
        echo "      no latency figures and no per-app routing."
        return 1
    fi
    mkdir -p "$STATE_DIR"
    local tmp
    tmp=$(mktemp -d -t audio_route) || return 1
    write_probe_src "$tmp/probe.swift"
    local hash bin old
    hash=$(shasum -a 256 "$tmp/probe.swift" | cut -c1-16)
    bin="$STATE_DIR/probe_$hash"
    if [ ! -x "$bin" ]; then
        echo "Compiling the CoreAudio probe (first run only, 10-30 s)..."
        if ! xcrun swiftc -O -o "$bin" "$tmp/probe.swift" 2>"$tmp/err"; then
            echo "Probe failed to compile; falling back to system_profiler. Compiler output:"
            tail -n 15 "$tmp/err" | sed 's/^/  /'
            rm -rf "$tmp"
            return 1
        fi
        # Drop probes built from older versions of this script.
        for old in "$STATE_DIR"/probe_*; do
            [ "$old" = "$bin" ] || rm -f "$old"
        done
    fi
    rm -rf "$tmp"
    PROBE="$bin"
    return 0
}

run_probe() {
    PROBE_OUT=$(run_step 20 "$PROBE" 2>&1)
}

show_probe() {
    printf '%s\n' "$PROBE_OUT" | while IFS= read -r line; do
        case "$line" in
            "FLAG "*) ;;
            "@@ "*) section "${line#@@ }" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done
}

# Without the probe: system_profiler, emitting the same FLAG lines.
fallback_audio() {
    section "Audio devices (system_profiler)"
    local sp
    sp=$(run_step 30 system_profiler SPAudioDataType 2>/dev/null)
    printf '%s\n' "$sp" | sed -n '/Devices:/,$p' | sed 's/^        //'
    PROBE_OUT=$(printf '%s\n' "$sp" | awk '
        function flush() {
            if (dev == "") return
            if (isout) { print "FLAG default_name=" dev; print "FLAG default_transport=" tr }
            if (isin && tr ~ /^Bluetooth/) print "FLAG input_bluetooth=1"
        }
        /:$/ && !/: / { flush(); dev = $0; sub(/^ */, "", dev); sub(/:$/, "", dev); isout = 0; isin = 0; tr = ""; next }
        /Default Output Device: Yes/ { isout = 1 }
        /Default Input Device: Yes/ { isin = 1 }
        /Transport:/ { tr = $0; sub(/^.*Transport: */, "", tr) }
        END { flush() }
    ')
}

# ---------------------------------------------------------------------------
# Other checks
# ---------------------------------------------------------------------------
ps_section() {
    section "Capture / EQ / routing apps running (ps)"
    PS_INTERCEPTORS=$(ps -axo pid=,comm= | grep -iE "$INTERCEPTOR_RE" | grep -v -e 'audio_route' -e 'grep')
    if [ -z "$PS_INTERCEPTORS" ]; then
        echo "  none of the known apps are running"
        return
    fi
    printf '%s\n' "$PS_INTERCEPTORS" | while read -r pid comm; do
        printf '  %-7s %s\n' "$pid" "$(basename "$comm")"
    done
}

hal_section() {
    section "Third-party audio drivers (HAL plug-ins)"
    local dir entry found=0
    for dir in "/Library/Audio/Plug-Ins/HAL" "$HOME/Library/Audio/Plug-Ins/HAL"; do
        [ -d "$dir" ] || continue
        for entry in "$dir"/*; do
            [ -e "$entry" ] || continue
            echo "  $entry"
            HAL_LIST="${HAL_LIST}$(basename "$entry")
"
            found=1
        done
    done
    if [ "$found" -eq 0 ]; then
        echo "  none (Apple's drivers live in /System; tap-based apps like Vorssaint/EQBar install none)"
    fi
}

bluetooth_section() {
    section "Bluetooth link"
    local sp connected target
    sp=$(run_step 30 system_profiler SPBluetoothDataType 2>/dev/null)
    if [ -z "$sp" ]; then
        echo "  system_profiler returned nothing"
        return
    fi
    connected=$(printf '%s\n' "$sp" | awk '/^ *Connected: *$/ { f = 1; next } /^ *Not Connected: *$/ { f = 0 } f' | sed 's/^      /  /')
    if [ -z "$connected" ]; then
        echo "  no connected Bluetooth devices listed"
    else
        printf '%s\n' "$connected"
    fi
    target=$(flag default_name | head -n1)
    BT_RSSI=$(printf '%s\n' "$sp" | awk -v target="$target" '
        /^ *Connected: *$/ { f = 1; next }
        /^ *Not Connected: *$/ { f = 0 }
        f && /:$/ && !/: / { d = $0; sub(/^ */, "", d); sub(/:$/, "", d); next }
        f && /RSSI:/ && d == target { v = $0; sub(/^.*RSSI: */, "", v); print v; exit }
    ')
    if [ -n "$BT_RSSI" ]; then
        echo "  RSSI of the output device: $BT_RSSI dBm (around -60 or better is fine; below -70 means resends and bigger buffers)"
    else
        echo "  (no RSSI reported for the output device; Option-click the Bluetooth menu bar icon to see it)"
    fi
}

bt_log_section() {
    section "Bluetooth codec (log scan, best effort)"
    local out
    out=$(run_step 90 log show --last 10m --style compact \
        --predicate 'process == "bluetoothd" AND (eventMessage CONTAINS[c] "codec" OR eventMessage CONTAINS " AAC" OR eventMessage CONTAINS "SBC")' \
        2>/dev/null | grep -v '^Timestamp' | tail -n 12)
    if [ -n "$out" ]; then
        printf '%s\n' "$out" | sed 's/^/  /'
    else
        echo "  nothing found. The codec is logged when the audio link is set up: reconnect the"
        echo "  headphones, start playback, re-run with --bt-log. Recent macOS may redact it as <private>."
    fi
    echo "  Macs use AAC or SBC only (no aptX on Apple silicon); both sit in the same latency range."
}

# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
verdict() {
    section "What adds delay"
    local name transport lat active idle n proc_list found=0
    name=$(flag default_name | head -n1)
    transport=$(flag default_transport | head -n1)
    lat=$(flag default_latency_ms | head -n1)
    proc_list=$(flag proc_list | head -n1)

    case "$transport" in
        Bluetooth*)
            echo "- Bluetooth output (${name}). Driver-reported latency: ${lat:-unknown (needs the probe)} ms."
            echo "  That is codec + radio buffering, the floor for this output. Nothing on the Mac removes it;"
            echo "  only a low-latency/game mode on the headphones, a 2.4 GHz dongle or a cable goes lower."
            ;;
        Aggregate|Auto-aggregate)
            echo "- The default output is an aggregate/multi-output device (${name}). Aggregates add"
            echo "  buffering and drift correction. Select the headphones directly in System Settings > Sound."
            found=1
            ;;
        "")
            echo "- Default output unknown."
            ;;
        *)
            echo "- Output: ${name} [${transport}], reported latency ${lat:-unknown} ms."
            ;;
    esac

    if [ "$proc_list" = "1" ]; then
        active=$(flag interceptor | awk -F'|' '$2 == 1 || $3 == 1 { print $1 }' | sort -u)
        idle=$(flag interceptor | awk -F'|' '$2 != 1 && $3 != 1 { print $1 }' | sort -u)
    else
        active=$(printf '%s\n' "$PS_INTERCEPTORS" | while read -r pid comm; do [ -n "$comm" ] && basename "$comm"; done | sort -u)
        idle=""
    fi

    n=0
    [ -n "$active" ] && n=$(count_lines "$active")
    if [ "$n" -ge 2 ]; then
        echo "- ${n} apps are capturing and re-playing audio: $(printf '%s' "$active" | tr '\n' ',' | sed 's/,$//; s/,/, /g')."
        echo "  Each one adds its own buffer on top of Bluetooth. If both process the same output,"
        echo "  the stacked taps are the most likely cause on the Mac side."
        found=1
    elif [ "$n" -eq 1 ]; then
        echo "- ${active} captures and re-plays audio: one extra buffer on top of Bluetooth (usually tens of ms)."
        found=1
    fi
    if [ "$n" -ge 1 ]; then
        echo "  A/B test: play the same clip, quit them from the menu bar one at a time, compare."
        echo "  If the delay drops, keep one, or switch off the sound features in the other."
        [ "$proc_list" = "1" ] || echo "  (macOS < 14: can't tell whether they are processing audio or just running.)"
    fi
    if [ -n "$idle" ]; then
        echo "- Running but not processing audio right now (not in the path): $(printf '%s' "$idle" | tr '\n' ',' | sed 's/,$//; s/,/, /g')."
    fi

    if [ -n "$(flag input_bluetooth)" ]; then
        echo "- The default INPUT is a Bluetooth mic. When anything opens it, the headset switches to"
        echo "  call mode (HFP): mono, low quality. Set input to the built-in mic."
        found=1
    fi

    if [ -n "$BT_RSSI" ] && [ "$BT_RSSI" -lt -70 ] 2>/dev/null; then
        echo "- Weak Bluetooth signal (${BT_RSSI} dBm): resends make macOS keep a bigger buffer."
        echo "  Move closer, move USB 3 hubs/drives away, or put Wi-Fi on 5 GHz."
        found=1
    fi

    if [ -n "$(flag virtual_device)$(flag aggregate_device)$HAL_LIST" ]; then
        echo "- Virtual/aggregate devices or drivers are installed but not the default output, so they"
        echo "  aren't in the path unless an app is routed to them explicitly."
    fi

    if [ "$found" -eq 0 ]; then
        case "$transport" in
            Bluetooth*) echo "- No extra stage found on the Mac side: the delay is the Bluetooth link itself." ;;
        esac
    fi
}

# ---------------------------------------------------------------------------
# Optional: restart coreaudiod
# ---------------------------------------------------------------------------
restart_coreaudio() {
    section "Restart Core Audio"
    echo "  Runs: sudo killall coreaudiod"
    echo "  Effect: all audio stops for 1-3 s, launchd restarts the daemon, apps reconnect."
    echo "  Vorssaint/EQBar may need a few seconds (or a relaunch) to re-attach their taps."
    echo "  Helps when latency crept up over a session or a tap is stuck; it does not"
    echo "  lower the Bluetooth floor. Nothing on disk changes."
    if [ ! -t 0 ]; then
        echo "  Not an interactive terminal; skipped."
        return
    fi
    local answer i
    printf '  Type RESTART to continue: '
    read -r answer
    if [ "$answer" != "RESTART" ]; then
        echo "  Skipped."
        return
    fi
    if ! sudo killall coreaudiod; then
        echo "  killall failed."
        return
    fi
    echo "  Waiting for coreaudiod..."
    i=0
    while [ "$i" -lt 10 ]; do
        pgrep -x coreaudiod >/dev/null 2>&1 && break
        sleep 1
        i=$((i + 1))
    done
    sleep 2
    if [ -n "$PROBE" ]; then
        run_probe
        echo "  After restart: $(flag default_name | head -n1) [$(flag default_transport | head -n1)], reported latency $(flag default_latency_ms | head -n1) ms"
    else
        echo "  coreaudiod is $(pgrep -x coreaudiod >/dev/null 2>&1 && echo running || echo 'not back yet')."
    fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
usage() {
    sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'
}

main() {
    local do_bt_log=0 do_restart=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --bt-log) do_bt_log=1 ;;
            --restart-coreaudio) do_restart=1 ;;
            -h|--help) usage; exit 0 ;;
            *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
        esac
        shift
    done

    echo "${BOLD}audio_route.sh${RESET}  $(date '+%Y-%m-%d %H:%M')  macOS $(sw_vers -productVersion 2>/dev/null)"

    if build_probe; then
        run_probe
        show_probe
    else
        fallback_audio
    fi

    ps_section
    hal_section
    bluetooth_section
    [ "$do_bt_log" -eq 1 ] && bt_log_section
    verdict
    [ "$do_restart" -eq 1 ] && restart_coreaudio
    exit 0
}

main "$@"
