#!/bin/bash
# usage: ghidra_queue.sh <queue-file>
# Runs a saved GHIDRA_QUEUE_OUT file largest-first with live progress, ETA, and summary.
# Env: JOBS (default 5), GHIDRA_HEADLESS_MAXMEM (default 7G), KEEP_GHIDRA_PROJECTS (default 1).
set -eu
if [ $# -lt 1 ] || [ ! -f "$1" ]; then
  echo "usage: $0 <queue-file>" >&2
  exit 1
fi
TD="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
exec python3 -I "$TD/runner.py" --run-queue "$1"
