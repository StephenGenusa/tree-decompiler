#!/bin/bash
# usage: ghidra_one.sh <source-root> <output-root> <relpath>
# Imports one binary into its own Ghidra project and decompiles every function.
# Env: GHIDRA_INSTALL_DIR, GHIDRA_HEADLESS_MAXMEM (default 6G), GHIDRA_CPUS (default 4),
#      GHIDRA_TIMEOUT (default 5400s / 90m hard cap; 0 disables),
#      GHIDRA_ANALYSIS_TIMEOUT (default 1500s / 25m), GHIDRA_DECOMPILE_TIMEOUT (default 3300s / 55m; 0 disables),
#      KEEP_GHIDRA_PROJECTS (default 1; set 0 to remove .gpr/.rep after a successful run).
set -u
resolve_ghidra_dir() {
  if [ -n "${GHIDRA_INSTALL_DIR:-}" ]; then
    echo "$GHIDRA_INSTALL_DIR"
  elif command -v analyzeHeadless >/dev/null 2>&1; then
    dirname "$(dirname "$(readlink -f "$(command -v analyzeHeadless)")")"
  else
    ls -dt "$HOME"/Projects/ghidra_*_PUBLIC /opt/ghidra* 2>/dev/null | head -1 || true
  fi
}

G="$(resolve_ghidra_dir)"
if [ -z "$G" ] || [ ! -x "$G/support/analyzeHeadless" ]; then
  echo "error: analyzeHeadless not found; set GHIDRA_INSTALL_DIR" >&2
  exit 1
fi

TD="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
SRC="$1"; OUTROOT="$2"; f="$3"
OUT="$OUTROOT/ghidra"; PROJ="$OUTROOT/ghidra_projects"; LOG="$OUTROOT/ghidra_logs"
mkdir -p "$OUT" "$PROJ" "$LOG"
subd="$(dirname "$f")"
outdir="$OUT"
[ "$subd" != "." ] && outdir="$OUT/$subd"
# project name keeps full relpath including extension so foo.dll and foo.exe never collide
pname="$(echo "$f" | tr '/ .' '___')"

GHIDRA_ANALYSIS_TIMEOUT="${GHIDRA_ANALYSIS_TIMEOUT:-1500}"
GHIDRA_DECOMPILE_TIMEOUT="${GHIDRA_DECOMPILE_TIMEOUT:-3300}"
GHIDRA_TIMEOUT="${GHIDRA_TIMEOUT:-5400}"

export GHIDRA_HEADLESS_MAXMEM="${GHIDRA_HEADLESS_MAXMEM:-6G}"
cmd=(
  "$G/support/analyzeHeadless" "$PROJ" "$pname"
  -import "$SRC/$f" -overwrite -max-cpu "${GHIDRA_CPUS:-4}"
  -analysisTimeoutPerFile "$GHIDRA_ANALYSIS_TIMEOUT"
  -scriptPath "$TD/ghidra_scripts" -postScript DecompileAll.java "$outdir" "$GHIDRA_DECOMPILE_TIMEOUT"
)
if [ "$GHIDRA_TIMEOUT" -gt 0 ] 2>/dev/null && command -v timeout >/dev/null 2>&1; then
  timeout --kill-after=30 "$GHIDRA_TIMEOUT" "${cmd[@]}" < /dev/null > "$LOG/$pname.log" 2>&1
else
  "${cmd[@]}" < /dev/null > "$LOG/$pname.log" 2>&1
fi
rc=$?
summary="$(grep -o 'DECOMPILE_SUMMARY.*' "$LOG/$pname.log" | tail -1)"
if [ "${KEEP_GHIDRA_PROJECTS:-1}" = "0" ] && [ "$rc" -eq 0 ] && [ -n "$summary" ]; then
  rm -rf "$PROJ/$pname.gpr" "$PROJ/$pname.rep"
fi
echo -e "$f\texit=$rc\t$summary"
