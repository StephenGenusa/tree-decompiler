#!/bin/bash
# usage: backends/lua.sh <src_root> <out_root> <relpath>
# Decompiles Lua bytecode (.luac) into <out_root>/lua/.
# Tool order: unluac -> java -jar $UNLUAC_JAR -> luadec.
# Exit codes: 0 = ok, 127 = no tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"

has_unluac=0; has_jar=0; has_luadec=0
command -v unluac >/dev/null 2>&1 && has_unluac=1
if [ -n "${UNLUAC_JAR:-}" ] && [ -f "$UNLUAC_JAR" ] && command -v java >/dev/null 2>&1; then has_jar=1; fi
command -v luadec >/dev/null 2>&1 && has_luadec=1

if [ "$has_unluac" -eq 0 ] && [ "$has_jar" -eq 0 ] && [ "$has_luadec" -eq 0 ]; then
  exit 127
fi

mkdir -p "$OUT/lua"
stem="${rel%.*}"
if awk -F'\t' -v s="$stem" -v p="$rel" '$1==s && $2!=p{f=1} END{exit !f}' "$OUT/lua/.stems" 2>/dev/null; then
  stem="$rel"
fi
printf "%s\t%s\n" "${rel%.*}" "$rel" >> "$OUT/lua/.stems"

outf="$OUT/lua/$stem.lua"
mkdir -p "$(dirname "$outf")"
tool=FAILED

if [ "$has_unluac" -eq 1 ]; then
  if timeout 300 unluac "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=unluac
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_jar" -eq 1 ]; then
  if timeout 300 java -jar "$UNLUAC_JAR" "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=unluac-jar
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_luadec" -eq 1 ]; then
  if timeout 300 luadec "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=luadec
  fi
fi

[ -s "$outf.err" ] || rm -f "$outf.err"
lines="$( [ -f "$outf" ] && wc -l < "$outf" || echo 0 )"
printf "%s\t%s\t%s lines\n" "$rel" "$tool" "$lines" >> "$OUT/lua/_log.tsv"
[ "$tool" != FAILED ]
