#!/bin/bash
# usage: ghidra_job.sh <source-dir> <output-dir> <relpath> <kind> <sha256|-> [hash-index]
# Runs Ghidra on one queued binary and records it in hash_index.tsv only if the run succeeded.
# Success = exit 0 AND a DECOMPILE_SUMMARY line (analyzeHeadless can exit 0 when the script failed).
# sha256 "-" means never record (for example, the IL step of a mixed binary failed).
set -u
TD="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
SRC="$1"; OUT="$2"; rel="$3"; kind="${4:-}"; h="${5:--}"; INDEX="${6:-$OUT/hash_index.tsv}"
sub="$(basename "$SRC")"
r=$("$TD/ghidra_one.sh" "$SRC" "$OUT" "$rel")
echo -e "$sub\t$r" | tee -a "$OUT/ghidra_results.tsv"
if [ "$h" != - ] && [[ "$r" == *$'\t'exit=0$'\t'DECOMPILE_SUMMARY* ]]; then
  printf "%s\t%s\t%s\t%s\n" "$h" "$sub" "$rel" "$kind" >> "$INDEX"
fi
