#!/bin/bash
# usage: backends/dotnet.sh <src_root> <out_root> <relpath>
# Decompiles a managed or mixed .NET assembly.
# Env: DOTNET_MODE = auto (default: C# via ilspycmd, fallback to IL) | csharp | il | both
#      DEOBFUSCATE = 0 (default) | 1 (run backends/deobfuscate_dotnet.sh pre-pass before decompiling)
# Exit codes: 0 = ok, 127 = no required tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"; hint="${4:-${OBFUSCATOR_HINT:-}}"
MODE="${DOTNET_MODE:-auto}"
TD="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"

INFILE="$SRC/$rel"
if [ "${DEOBFUSCATE:-0}" = "1" ]; then
  if "$TD/deobfuscate_dotnet.sh" "$SRC" "$OUT" "$rel" "$hint" && [ -s "$OUT/deobfuscated/$rel" ]; then
    INFILE="$OUT/deobfuscated/$rel"
  fi
fi

find_ilspycmd() {
  if command -v ilspycmd >/dev/null 2>&1; then command -v ilspycmd
  elif [ -x "$HOME/.dotnet/tools/ilspycmd" ]; then echo "$HOME/.dotnet/tools/ilspycmd"
  fi
}

resolve_stem() {
  local base_dir="$1" r="$2"
  local stem="${r%.*}"
  mkdir -p "$base_dir"
  if awk -F'\t' -v s="$stem" -v p="$r" '$1==s && $2!=p{f=1} END{exit !f}' "$base_dir/.stems" 2>/dev/null; then
    stem="$r"
  fi
  printf "%s\t%s\n" "${r%.*}" "$r" >> "$base_dir/.stems"
  printf "%s" "$stem"
}

run_csharp() {
  local ilspy
  ilspy="$(find_ilspycmd)"
  [ -n "$ilspy" ] || return 127
  local stem odir errfile
  stem="$(resolve_stem "$OUT/csharp" "$rel")"
  odir="$OUT/csharp/$stem"
  errfile="$OUT/csharp/$stem.err"
  mkdir -p "$odir"
  if timeout 900 "$ilspy" -p -o "$odir" "$INFILE" > /dev/null 2> "$errfile" && [ -n "$(find "$odir" -type f -print -quit 2>/dev/null)" ]; then
    [ -s "$errfile" ] || rm -f "$errfile"
    local nfiles
    nfiles="$(find "$odir" -type f | wc -l)"
    mkdir -p "$OUT/csharp"
    printf "%s\tilspycmd-cs\t%s files\n" "$rel" "$nfiles" >> "$OUT/csharp/_log.tsv"
    return 0
  fi
  [ -s "$errfile" ] || rm -f "$errfile"
  mkdir -p "$OUT/csharp"
  printf "%s\tFAILED\t0 files\n" "$rel" >> "$OUT/csharp/_log.tsv"
  return 1
}

run_il() {
  local has_ik=0 has_mo=0 ilspy=""
  command -v ikdasm >/dev/null 2>&1 && has_ik=1
  command -v monodis >/dev/null 2>&1 && has_mo=1
  ilspy="$(find_ilspycmd)"
  if [ "$has_ik" -eq 0 ] && [ "$has_mo" -eq 0 ] && [ -z "$ilspy" ]; then
    return 127
  fi
  local stem o tool
  stem="$(resolve_stem "$OUT/il" "$rel")"
  o="$OUT/il/$stem.il"
  mkdir -p "$(dirname "$o")"
  if [ "$has_ik" -eq 1 ] && timeout 300 ikdasm "$INFILE" > "$o" 2> "$o.err" && [ -s "$o" ]; then tool=ikdasm
  elif [ "$has_mo" -eq 1 ] && timeout 300 monodis "$INFILE" > "$o" 2> "$o.err" && [ -s "$o" ]; then tool=monodis
  elif [ -n "$ilspy" ] && timeout 900 "$ilspy" -il "$INFILE" > "$o" 2> "$o.err" && [ -s "$o" ]; then tool=ilspycmd-il
  else tool=FAILED; fi
  [ -s "$o.err" ] || rm -f "$o.err"
  printf "%s\t%s\t%s lines\n" "$rel" "$tool" "$([ -f "$o" ] && wc -l < "$o" || echo 0)" >> "$OUT/il/_log.tsv"
  [ "$tool" != FAILED ]
}

case "$MODE" in
  csharp)
    run_csharp
    exit $?
    ;;
  il)
    run_il
    exit $?
    ;;
  both)
    rc_cs=0; run_csharp || rc_cs=$?
    rc_il=0; run_il || rc_il=$?
    if [ "$rc_cs" -eq 127 ] || [ "$rc_il" -eq 127 ]; then exit 127; fi
    [ "$rc_cs" -eq 0 ] && [ "$rc_il" -eq 0 ]
    exit $?
    ;;
  auto|*)
    rc_cs=0; run_csharp || rc_cs=$?
    if [ "$rc_cs" -eq 0 ]; then exit 0; fi
    rc_il=0; run_il || rc_il=$?
    if [ "$rc_il" -eq 0 ]; then exit 0; fi
    if [ "$rc_cs" -eq 127 ] && [ "$rc_il" -eq 127 ]; then exit 127; fi
    exit 1
    ;;
esac
