#!/bin/bash
# usage: backends/pyc.sh <src_root> <out_root> <relpath> [pyc_format]
# Decompiles Python bytecode (.pyc) into <out_root>/python/.
# Always prefers pycdc (Decompyle++, Python 1.0-3.13) for clean output; if pycdc is
# missing, fails, or emits "# WARNING: Decompyle incomplete" on Python <= 3.8,
# automatically rescues via uncompyle6 -> decompyle3 (preserving partial pycdc output
# if the fallbacks also fail).
# Exit codes: 0 = ok, 127 = no tool installed, 1 = tool ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"; pyc_fmt="${4:-}"

has_pycdc=0; has_u6=0; has_d3=0
command -v pycdc >/dev/null 2>&1 && has_pycdc=1
command -v uncompyle6 >/dev/null 2>&1 && has_u6=1
command -v decompyle3 >/dev/null 2>&1 && has_d3=1

if [ "$has_pycdc" -eq 0 ] && [ "$has_u6" -eq 0 ] && [ "$has_d3" -eq 0 ]; then
  exit 127
fi

is_legacy_py=0
case "$pyc_fmt" in
  ""|PYC-2.*|PYC-3.0|PYC-3.1|PYC-3.2|PYC-3.3|PYC-3.4|PYC-3.5|PYC-3.6|PYC-3.7|PYC-3.8)
    is_legacy_py=1
    ;;
esac

mkdir -p "$OUT/python"
stem="${rel%.*}"
if awk -F'\t' -v s="$stem" -v p="$rel" '$1==s && $2!=p{f=1} END{exit !f}' "$OUT/python/.stems" 2>/dev/null; then
  stem="$rel"
fi
printf "%s\t%s\n" "${rel%.*}" "$rel" >> "$OUT/python/.stems"

outf="$OUT/python/$stem.py"
mkdir -p "$(dirname "$outf")"
tool=FAILED
need_fallback=1

# 1. Try pycdc first (all versions)
if [ "$has_pycdc" -eq 1 ]; then
  if timeout 300 pycdc "$SRC/$rel" > "$outf" 2> "$outf.err" && [ -s "$outf" ]; then
    tool=pycdc
    if ! grep -q "WARNING: Decompyle incomplete" "$outf" 2>/dev/null; then
      need_fallback=0
    elif [ "$is_legacy_py" -eq 0 ]; then
      # Python 3.9+: uncompyle6/decompyle3 do not support 3.9+, keep pycdc result
      need_fallback=0
    fi
  fi
fi

# 2. Fallback / rescue via uncompyle6 -> decompyle3 (writes to temp file so partial pycdc output is never lost)
if [ "$need_fallback" -eq 1 ]; then
  tmpf="$(mktemp)"
  tmperr="$(mktemp)"
  rescued=0
  if [ "$has_u6" -eq 1 ]; then
    if timeout 300 uncompyle6 "$SRC/$rel" > "$tmpf" 2> "$tmperr" && [ -s "$tmpf" ]; then
      mv "$tmpf" "$outf"
      mv "$tmperr" "$outf.err"
      tool=uncompyle6
      rescued=1
    fi
  fi
  if [ "$rescued" -eq 0 ] && [ "$has_d3" -eq 1 ]; then
    if timeout 300 decompyle3 "$SRC/$rel" > "$tmpf" 2> "$tmperr" && [ -s "$tmpf" ]; then
      mv "$tmpf" "$outf"
      mv "$tmperr" "$outf.err"
      tool=decompyle3
      rescued=1
    fi
  fi
  rm -f "$tmpf" "$tmperr"
fi

[ -s "$outf.err" ] || rm -f "$outf.err"
lines="$( [ -f "$outf" ] && wc -l < "$outf" || echo 0 )"
printf "%s\t%s\t%s lines\n" "$rel" "$tool" "$lines" >> "$OUT/python/_log.tsv"
[ "$tool" != FAILED ]
