#!/bin/sh
# Ensure the SWD GDB server (init.sh) is up before anything opens a GDB
# connection to the device. Invoked by the Makefile ahead of loadram/flash.
#
#   sh ensure_gdb_server.sh            # start init.sh iff nothing answers on the port
#   sh ensure_gdb_server.sh --restart  # kill any running server, then start fresh
#
# Overridables: GDB_SERVER_HOST, GDB_SERVER_PORT, INIT_SH, GDB_SERVER_LOG.

HOST="${GDB_SERVER_HOST:-127.0.0.1}"
PORT="${GDB_SERVER_PORT:-1337}"
INIT_SH="${INIT_SH:-$(dirname "$0")/init.sh}"
LOG="${GDB_SERVER_LOG:-$(dirname "$0")/build/gdb-server.log}"

port_open() {
    # Passive LISTEN check only: probe-rs gdb treats any TCP accept as its
    # GDB client and exits when that connection drops, so a connect-based
    # probe (nc -z) would kill the very server we're checking for.
    lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1
}

if [ "$1" = "--restart" ] && port_open; then
    echo "Stopping existing GDB server on $HOST:$PORT..."
    pkill -f "probe-rs gdb" 2>/dev/null
    # Wait for the port to actually free up so the new server can bind it
    i=0
    while port_open && [ "$i" -lt 10 ]; do sleep 0.5; i=$((i + 1)); done
fi

if port_open; then
    echo "GDB server already up on $HOST:$PORT"
    exit 0
fi

if [ ! -f "$INIT_SH" ]; then
    echo "error: $INIT_SH not found (set INIT_SH to your probe bring-up script)" >&2
    exit 1
fi

mkdir -p "$(dirname "$LOG")"
echo "GDB server not answering on $HOST:$PORT — starting $INIT_SH (log: $LOG)"
nohup sh "$INIT_SH" >"$LOG" 2>&1 &

# Probe bring-up (glasgow + probe-rs) takes a few seconds
i=0
while [ "$i" -lt 30 ]; do
    if port_open; then
        echo "GDB server up on $HOST:$PORT"
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done

echo "error: GDB server did not come up within 30s; last log lines:" >&2
tail -n 20 "$LOG" >&2
exit 1
