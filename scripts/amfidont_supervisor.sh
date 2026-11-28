#!/bin/bash
# Keep amfidont available for vphone-cli. Run with sudo -b.
# Scope signals to matching amfidont processes and verify they exit before replacement.
# Log: ~/.vphone/amfidont-supervisor.log

set -u

VPHONE_APP="/Applications/vphone-cli.app"
PIDFILE="/tmp/amfidont-supervisor.pid"
WAKE_FILE="/tmp/amfidwake"
LOOP_SECS=5
PROBE_EVERY=12          # cycles between exec probes (12 * 5s = ~60s)
PROBE_WAIT=3            # bound before an alive probe counts as approved
DELIVER_TIMEOUT=30      # seconds max waiting for a fresh amfidont to deliver
START_RETRIES=3
LOG_MAX_BYTES=1048576   # past 1 MB keep the tail

# The pid this supervisor last started — the linger-check's own record
# (discovery via the scoped pgrep is the other source; both must be gone
# before any respawn).
SUPERVISED_PID=""

if [ "$(id -u)" -ne 0 ]; then
    echo "amfidont supervisor: must run as root (the lldb attach needs it)." >&2
    echo "fix: sudo -b scripts/amfidont_supervisor.sh" >&2
    exit 1
fi

# When invoked through sudo, use the invoking user’s home.
OWNER_HOME="${SUDO_USER:+/Users/$SUDO_USER}"
OWNER_HOME="${OWNER_HOME:-$HOME}"
AMFIDONT_BIN="$OWNER_HOME/Library/Python/3.9/bin/amfidont"
# Use a macOS binary for the AMFI probe because the guest daemon uses a different validation
# path.
PROBE_BIN="$VPHONE_APP/Contents/MacOS/vphone-cli"
LOG_FILE="$OWNER_HOME/.vphone/amfidont-supervisor.log"

if [ ! -x "$AMFIDONT_BIN" ]; then
    echo "amfidont supervisor: amfidont not found at $AMFIDONT_BIN" >&2
    exit 1
fi
if [ ! -x "$PROBE_BIN" ]; then
    echo "amfidont supervisor: probe binary not found at $PROBE_BIN" >&2
    exit 1
fi

log() {
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    if [ -f "$LOG_FILE" ] && [ "$(wc -c < "$LOG_FILE")" -gt "$LOG_MAX_BYTES" ]; then
        tail -n 2000 "$LOG_FILE" > "$LOG_FILE.tail" && mv "$LOG_FILE.tail" "$LOG_FILE"
    fi
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

amfid_pid() { pgrep -x amfid | head -1; }

# Process flags do not reliably identify an attached debugger.

# Probe the launcher with a deadline. Confirm the daemon exists before interpreting success.
daemon_alive() { [ -n "$(amfidont_pids)" ]; }
probe_state() {
    daemon_alive || { echo "daemon-absent"; return 1; }
    [ -x "$PROBE_BIN" ] || { echo "probe-binary-missing"; return 1; }
    "$PROBE_BIN" --help > /dev/null 2>&1 &
    local probe_pid=$!
    sleep "$PROBE_WAIT"
    if kill -0 "$probe_pid" 2>/dev/null; then
        kill -9 "$probe_pid" 2>/dev/null
        wait "$probe_pid" 2>/dev/null
        echo "approved-still-running"
        return 0
    fi
    wait "$probe_pid"
    local rc=$?
    echo "exited-rc=$rc"
    [ "$rc" -ne 137 ]
}

probe_ok() { probe_state > /dev/null; }

amfidont_pids() { pgrep -f "$AMFIDONT_BIN --spoof-apple"; }

kill_amfidont() {
    # Confirm all previously discovered daemon PIDs have exited before spawning a replacement.
    local pids prior pid
    prior="$(amfidont_pids)"
    [ -n "$prior" ] && {
        pids="$prior"
        kill $pids 2>/dev/null
        sleep 1
        pids="$(amfidont_pids)"
        [ -z "$pids" ] || {
            kill -9 $pids 2>/dev/null
            sleep 1
        }
    }
    for pid in $prior $SUPERVISED_PID; do
        kill -0 "$pid" 2>/dev/null || continue
        log "linger: amfidont pid $pid survived the kill discipline — not spawning over it"
        return 1
    done
    return 0
}

start_amfidont() {
    # Keep unbuffered daemon output so attach failures appear promptly in the log.
    PYTHONUNBUFFERED=1 nohup "$AMFIDONT_BIN" --spoof-apple --path "$VPHONE_APP" \
        >> "$LOG_FILE" 2>&1 &
    # The linger-check's own record: the pid a later respawn must prove gone
    # even if the scoped pgrep no longer lists it.
    SUPERVISED_PID=$!
}

# Wait for the fresh amfidont to actually deliver: poll the exec probe.
# Instant 137s during the first seconds are NORMAL (attach + breakpoint
# setup in progress); approval (still-running at PROBE_WAIT) is the only
# healthy signal we trust.
wait_delivering() {
    local deadline=$(( SECONDS + DELIVER_TIMEOUT ))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if probe_ok; then
            return 0
        fi
        wake_amfid
        sleep 2
    done
    return 1
}

# Rebuild the daemon with bounded retries and verify launcher execution after each attempt.
ensure_started() {
    local attempt outcome
    for attempt in 1 2 3; do
        # LINGER-CHECK gate: a return 1 from kill_amfidont means a prior
        # instance survived the discipline — the spawn is HELD (never a
        # double-spawn); backoff and let the next attempt or cycle retry.
        if ! kill_amfidont; then
            log "spawn-held: amfidont still lingering (attempt $attempt) — no spawn"
            churn_sleep $(( attempt * 5 ))
            continue
        fi
        # Wake amfid before starting the daemon so there is a live attach target.
        wake_amfid
        start_amfidont
        outcome="$(wait_delivering && echo approved || echo denied)"
        if [ "$outcome" = "approved" ]; then
            log "delivering-verified (attempt $attempt, probe approved)"
            return 0
        fi
        log "not-delivering after ${DELIVER_TIMEOUT}s window (attempt $attempt) — rebuild"
        churn_sleep $(( attempt * 5 ))
    done
    return 1
}

wake_amfid() {
    # Periodic validation requests keep amfid active.
    cp /usr/bin/true "$WAKE_FILE" 2>/dev/null && \
        codesign -f -s - "$WAKE_FILE" > /dev/null 2>&1
}

churn_sleep() {
    # Keep issuing validation requests during retry delays.
    local remaining="$1"
    while [ "$remaining" -gt 0 ]; do
        wake_amfid
        sleep 1
        remaining=$(( remaining - 1 ))
    done
}

cleanup() { rm -f "$PIDFILE"; }

loop() {
    # Exit on TERM or INT so a replacement supervisor can take over.
    trap cleanup EXIT
    trap 'exit 0' INT TERM
    echo "$$" > "$PIDFILE"
    log "startup: resident loop pid $$ (cycle ${LOOP_SECS}s, probe every ${PROBE_EVERY} cycles)"
    local cycle=0 outcome
    while true; do
        cycle=$(( cycle + 1 ))
        # The exec probe is the ONLY health oracle (see ORACLE WARNING above):
        # probed every cycle while fresh (1st cycle of a rebuild) and every
        # PROBE_EVERY-th cycle thereafter.
        if [ $(( cycle % PROBE_EVERY )) -eq 1 ]; then
            # Rebuild the daemon when validation coverage lapses.
            outcome="$(probe_state)" || {
                log "probe-lapse ($outcome) at cycle $cycle — re-attach"
                ensure_started || log "not-delivering: 3 attempts — retrying next cycle"
            }
        fi
        if ! wake_amfid && [ $(( cycle % PROBE_EVERY )) -eq 1 ]; then
            log "waker-failed (codesign churn) at cycle $cycle"
        fi
        # Keep amfid active between checks.
        churn_sleep "$LOOP_SECS"
    done
}

resident_is_healthy() {
    # Require a live daemon before accepting the launcher probe result.
    local pid
    pid="$(cat "$PIDFILE" 2>/dev/null)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && daemon_alive && probe_ok
}

main() {
    if resident_is_healthy; then
        log "adopted-noop: resident loop $(cat "$PIDFILE") healthy (probe approved)"
        echo "amfidont supervisor: already healthy — resident loop pid $(cat "$PIDFILE"), probe approved. Nothing to do."
        exit 0
    fi

    local old
    old="$(cat "$PIDFILE" 2>/dev/null)"
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
        log "takeover-killed-loop: pid $old"
        kill "$old" 2>/dev/null
        sleep 1
    fi
    log "takeover-killed-amfidont: $(amfidont_pids | tr '\n' ' ')"
    if ensure_started; then
        echo "amfidont supervisor: rebuilt and verified — resident loop starting (log: $LOG_FILE)."
    else
        echo "amfidont supervisor: attach still failing after 3 attempts — loop will keep retrying (log: $LOG_FILE)." >&2
    fi
    loop
}

main
