#!/bin/bash
# usage: backends/wasm.sh <src_root> <out_root> <relpath>
# Decompiles WebAssembly (.wasm) into <out_root>/wasm/.
# Tool order: wasm-decompile -> wasm2c -> wasm-objdump.
# Exit codes: 0 = ok, 127 = no tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"

has_dcmp=0; has_2c=0; has_obj=0
command -v wasm-decompile >/dev/null 2>&1 && has_dcmp=1
command -v wasm2c >/dev/null 2>&1 && has_2c=1
command -v wasm-objdump >/dev/null 2>&1 && has_obj=1

if [ "$has_dcmp" -eq 0 ] && [ "$has_2c" -eq 0 ] && [ "$has_obj" -eq 0 ]; then
  exit 127
fi

mkdir -p "$OUT/wasm"
stem="${rel%.*}"
if awk -F'\t' -v s="$stem" -v p="$rel" '$1==s && $2!=p{f=1} END{exit !f}' "$OUT/wasm/.stems" 2>/dev/null; then
  stem="$rel"
fi
printf "%s\t%s\n" "${rel%.*}" "$rel" >> "$OUT/wasm/.stems"

base="$OUT/wasm/$stem"
mkdir -p "$(dirname "$base")"
tool=FAILED; outf=""

if [ "$has_dcmp" -eq 1 ]; then
  outf="$base.dcmp"
  if timeout 300 wasm-decompile "$SRC/$rel" -o "$outf" > /dev/null 2> "$base.err" && [ -s "$outf" ]; then
    tool=wasm-decompile
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_2c" -eq 1 ]; then
  outf="$base.c"
  if timeout 300 wasm2c "$SRC/$rel" -o "$outf" > /dev/null 2> "$base.err" && [ -s "$outf" ]; then
    tool=wasm2c
  fi
fi
if [ "$tool" = FAILED ] && [ "$has_obj" -eq 1 ]; then
  outf="$base.wat"
  if timeout 300 wasm-objdump -d "$SRC/$rel" > "$outf" 2> "$base.err" && [ -s "$outf" ]; then
    tool=wasm-objdump
  fi
fi

[ -s "$base.err" ] || rm -f "$base.err"
lines="$( [ -n "$outf" ] && [ -f "$outf" ] && wc -l < "$outf" || echo 0 )"
printf "%s\t%s\t%s lines\n" "$rel" "$tool" "$lines" >> "$OUT/wasm/_log.tsv"
[ "$tool" != FAILED ]
