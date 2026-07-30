#!/bin/sh
# Bring up the SWD probe and a probe-rs TCP GDB server at 127.0.0.1:1337.
#
# The Glasgow's two SWD ports (A0/A1 and B0/B1) are symmetric and
# interchangeable — which one this board is on depends on what else is
# plugged in. Default is B0/B1; override per-run without editing this file:
#   SWCLK=A0 SWDIO=A1 sh init.sh
# (or SWCLK=A0 SWDIO=A1 make loadram, which threads through ensure_gdb_server.sh)

set -e

SWCLK="${SWCLK:-B0}"
SWDIO="${SWDIO:-B1}"

glasgow safe || true
date
glasgow run probe-rs -V 5 --swclk "$SWCLK" --swdio "$SWDIO"
sleep 2
probe-rs gdb --probe 20b7:9db1:C3-20240303T140559Z:1:0 --protocol=swd --speed=1000 --gdb-connection-string 127.0.0.1:1337 --chip=py32f030x8
