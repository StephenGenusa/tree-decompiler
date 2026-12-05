#!/bin/bash
# usage: backends/jvm.sh <src_root> <out_root> <relpath> <jvm|android>
# Decompiles Java (.class, .jar, .war, .ear) and Android (.dex, .odex, .apk) binaries into <out_root>/java/.
# Exit codes: 0 = ok, 127 = no required tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"; kind="${4:-jvm}"

has_jadx=0; has_vf=0; has_cfr=0
command -v jadx >/dev/null 2>&1 && has_jadx=1
command -v vineflower >/dev/null 2>&1 && has_vf=1
command -v cfr >/dev/null 2>&1 && has_cfr=1

if [ "$kind" = android ]; then
  [ "$has_jadx" -eq 1 ] || exit 127
else
  if [ "$has_jadx" -eq 0 ] && [ "$has_vf" -eq 0 ] && [ "$has_cfr" -eq 0 ]; then
    exit 127
  fi
fi

mkdir -p "$OUT/java"
stem="${rel%.*}"
if awk -F'\t' -v s="$stem" -v p="$rel" '$1==s && $2!=p{f=1} END{exit !f}' "$OUT/java/.stems" 2>/dev/null; then
  stem="$rel"
fi
printf "%s\t%s\n" "${rel%.*}" "$rel" >> "$OUT/java/.stems"

odir="$OUT/java/$stem"
errfile="$OUT/java/$stem.err"
mkdir -p "$odir"

tool=FAILED
if [ "$has_jadx" -eq 1 ]; then
  if timeout 900 jadx -d "$odir" "$SRC/$rel" > /dev/null 2> "$errfile" && [ -n "$(find "$odir" -type f -print -quit 2>/dev/null)" ]; then
    tool=jadx
  fi
fi
if [ "$tool" = FAILED ] && [ "$kind" != android ] && [ "$has_vf" -eq 1 ]; then
  if timeout 900 vineflower "$SRC/$rel" "$odir" > /dev/null 2> "$errfile" && [ -n "$(find "$odir" -type f -print -quit 2>/dev/null)" ]; then
    tool=vineflower
  fi
fi
if [ "$tool" = FAILED ] && [ "$kind" != android ] && [ "$has_cfr" -eq 1 ]; then
  if timeout 900 cfr --outputdir "$odir" "$SRC/$rel" > /dev/null 2> "$errfile" && [ -n "$(find "$odir" -type f -print -quit 2>/dev/null)" ]; then
    tool=cfr
  fi
fi

[ -s "$errfile" ] || rm -f "$errfile"
nfiles="$(find "$odir" -type f 2>/dev/null | wc -l)"
printf "%s\t%s\t%s files\n" "$rel" "$tool" "$nfiles" >> "$OUT/java/_log.tsv"
[ "$tool" != FAILED ]
