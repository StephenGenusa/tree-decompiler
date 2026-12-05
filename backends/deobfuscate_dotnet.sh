#!/bin/bash
# usage: backends/deobfuscate_dotnet.sh <src_root> <out_root> <relpath>
# Opt-in .NET deobfuscation pre-pass writing a cleaned copy to <out_root>/deobfuscated/<relpath>.
# Never modifies the original binary.
# Tool order: custom DOTNET_DEOBFUSCATOR template -> de4dot-cex -> de4dot.
# Exit codes: 0 = ok, 127 = no deobfuscator installed, 1 = deobfuscator ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"

infile="$SRC/$rel"
outfile="$OUT/deobfuscated/$rel"
errfile="$outfile.err"

has_custom=0; has_cex=0; has_de4=0
[ -n "${DOTNET_DEOBFUSCATOR:-}" ] && has_custom=1
command -v de4dot-cex >/dev/null 2>&1 && has_cex=1
command -v de4dot >/dev/null 2>&1 && has_de4=1

if [ "$has_custom" -eq 0 ] && [ "$has_cex" -eq 0 ] && [ "$has_de4" -eq 0 ]; then
  exit 127
fi

mkdir -p "$(dirname "$outfile")" "$OUT/deobfuscated"
rm -f "$outfile"

tool=FAILED
if [ "$has_custom" -eq 1 ]; then
  cmd="${DOTNET_DEOBFUSCATOR//\{in\}/\"\$1\"}"
  cmd="${cmd//\{out\}/\"\$2\"}"
  if timeout 300 bash -c "$cmd" _ "$infile" "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]; then
    tool=custom
  fi
elif [ "$has_cex" -eq 1 ]; then
  if timeout 300 de4dot-cex -f "$infile" -o "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]; then
    tool=de4dot-cex
  fi
elif [ "$has_de4" -eq 1 ]; then
  if timeout 300 de4dot -f "$infile" -o "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]; then
    tool=de4dot
  fi
fi

[ -s "$errfile" ] || rm -f "$errfile"
printf "%s\t%s\n" "$rel" "$tool" >> "$OUT/deobfuscated/_log.tsv"
[ "$tool" != FAILED ]
