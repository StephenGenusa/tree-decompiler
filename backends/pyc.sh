#!/bin/bash
# usage: backends/pyc.sh <src_root> <out_root> <relpath>
# Decompiles Python bytecode (.pyc) into <out_root>/python/.
# Tool order: pycdc -> decompyle3 -> uncompyle6.
# Exit codes: 0 = ok, 127 = no tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"

has_pycdc=0; has_d3=0; has_u6=0
command -v pycdc >/dev/null 2>&1 && has_pycdc=1
command -v decompyle3 >/dev/null 2>&1 && has_d3=1
command -v uncompyle6 >/dev/null 2>&1 && has_u6=1

if [ "$has_pycdc" -eq 0 ] && [ "$has_d3" -eq 0 ] && [ "$has_u6" -eq 0 ]; then
  exit 127
fi

mkdir -p "$OUT/python"
stem="${rel%.*}"
if awk -F'\t' -v s="$stem" -v p="$rel" '$1==s && $2!=p{f=1} END{exit !f}' "$OUT/python/.stems" 2>/dev/null; then
  stem="$rel"
fi
printf "%s\t%s\n" "${rel%.*}" "$rel" >> "$OUT/python/.stems"

outf="$OUT/python/$stem.py"
mkdir -p "$(dirname "$outf")"
tool=FAILED

if [ "$has_pycdc" -eq 1 ]; then
  if timeout 300 pycdc "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=pycdc
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_d3" -eq 1 ]; then
  if timeout 300 decompyle3 "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=decompyle3
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_u6" -eq 1 ]; then
  if timeout 300 uncompyle6 "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=uncompyle6
  fi
fi

[ -s "$outf.err" ] || rm -f "$outf.err"
lines="$( [ -f "$outf" ] && wc -l < "$outf" || echo 0 )"
printf "%s\t%s\t%s lines\n" "$rel" "$tool" "$lines" >> "$OUT/python/_log.tsv"
[ "$tool" != FAILED ]
