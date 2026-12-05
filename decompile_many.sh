#!/bin/bash
# usage: decompile_many.sh [--dry-run|--plan] [--no-progress] [--auto-install-tools] [--deobfuscate] <target-dir>...
# Decompiles supported binaries under each <target-dir> into <target-dir>/decompiled.
# Delegates orchestration, pre-analysis, progress bars, ETA estimation, and signal handling to runner.py.
set -eu
TD="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
exec python3 -I "$TD/runner.py" "$@"
