#!/bin/bash
# usage: ghidra_one.sh <source-root> <output-root> <relpath>
# Imports one binary into its own Ghidra project and decompiles every function.
# Env: GHIDRA_INSTALL_DIR, GHIDRA_HEADLESS_MAXMEM (default 6G), GHIDRA_CPUS (default 4),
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
GHIDRA_HEADLESS_MAXMEM="${GHIDRA_HEADLESS_MAXMEM:-6G}" "$G/support/analyzeHeadless" "$PROJ" "$pname" \
  -import "$SRC/$f" -overwrite -max-cpu "${GHIDRA_CPUS:-4}" -analysisTimeoutPerFile 3600 \
  -scriptPath "$TD/ghidra_scripts" -postScript DecompileAll.java "$outdir" \
  > "$LOG/$pname.log" 2>&1
rc=$?
summary="$(grep -o 'DECOMPILE_SUMMARY.*' "$LOG/$pname.log" | tail -1)"
if [ "${KEEP_GHIDRA_PROJECTS:-1}" = "0" ] && [ "$rc" -eq 0 ] && [ -n "$summary" ]; then
  rm -rf "$PROJ/$pname.gpr" "$PROJ/$pname.rep"
fi
echo -e "$f\texit=$rc\t$summary"
