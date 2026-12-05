#!/bin/bash
# usage: backends/deobfuscate_dotnet.sh <src_root> <out_root> <relpath> [obfuscator_hint]
# Opt-in .NET deobfuscation pre-pass writing a cleaned copy to <out_root>/deobfuscated/<relpath>.
# Never modifies the original binary.
#
# Smart routing by obfuscator_hint (or explicit DEOBFUSCATOR_TOOL override):
#   - Custom DOTNET_DEOBFUSCATOR template (if set): always used first
#   - ".NET Reactor" hint: NETReactorSlayer.CLI -> de4dotEx -> de4dot -> asmresolver-clean
#   - "ConfuserEx" hint:   de4dotEx -> de4dot-cex -> de4dot -> asmresolver-clean
#   - Default / other:     de4dotEx -> de4dot-cex -> de4dot -> asmresolver-clean
#
# Env: DOTNET_DEOBFUSCATOR, DEOBFUSCATOR_TOOL (auto|de4dotEx|netreactorslayer|de4dot-cex|de4dot|asmresolver)
# Exit codes: 0 = ok, 127 = no applicable deobfuscator installed, 1 = tools ran and failed.
set -u
SRC="$1"; OUT="$2"; rel="$3"; hint="${4:-${OBFUSCATOR_HINT:-}}"
FORCE="${DEOBFUSCATOR_TOOL:-auto}"

infile="$SRC/$rel"
outfile="$OUT/deobfuscated/$rel"
errfile="$outfile.err"

has_custom=0; has_de4ex=0; has_nrs=0; has_cex=0; has_de4=0; has_asmr=0
[ -n "${DOTNET_DEOBFUSCATOR:-}" ] && has_custom=1
command -v de4dotEx >/dev/null 2>&1 && has_de4ex=1
command -v NETReactorSlayer.CLI >/dev/null 2>&1 && has_nrs=1
command -v de4dot-cex >/dev/null 2>&1 && has_cex=1
command -v de4dot >/dev/null 2>&1 && has_de4=1
command -v asmresolver-clean >/dev/null 2>&1 && has_asmr=1

run_custom() {
  [ "$has_custom" -eq 1 ] || return 127
  local cmd="${DOTNET_DEOBFUSCATOR//\{in\}/\"\$1\"}"
  cmd="${cmd//\{out\}/\"\$2\"}"
  timeout 300 bash -c "$cmd" _ "$infile" "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]
}

run_de4dotex() {
  [ "$has_de4ex" -eq 1 ] || return 127
  timeout 300 de4dotEx -f "$infile" -o "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]
}

run_de4dot_cex() {
  [ "$has_cex" -eq 1 ] || return 127
  timeout 300 de4dot-cex -f "$infile" -o "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]
}

run_de4dot() {
  [ "$has_de4" -eq 1 ] || return 127
  timeout 300 de4dot -f "$infile" -o "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]
}

run_netreactorslayer() {
  [ "$has_nrs" -eq 1 ] || return 127
  local workdir base stem ext slayed
  workdir="$(mktemp -d)"
  base="$(basename "$infile")"
  cp "$infile" "$workdir/$base"
  if timeout 300 NETReactorSlayer.CLI "$workdir/$base" --no-pause True > /dev/null 2> "$errfile"; then
    stem="${base%.*}"; ext="${base##*.}"
    slayed="$workdir/${stem}_Slayed.${ext}"
    if [ -s "$slayed" ]; then
      cp "$slayed" "$outfile"
      rm -rf "$workdir"
      return 0
    fi
  fi
  rm -rf "$workdir"
  return 1
}

run_asmresolver() {
  [ "$has_asmr" -eq 1 ] || return 127
  timeout 300 asmresolver-clean "$infile" "$outfile" > /dev/null 2> "$errfile" && [ -s "$outfile" ]
}

# Build ordered candidate chain
candidates=()
if [ "$has_custom" -eq 1 ]; then
  candidates=(custom)
elif [ "$FORCE" != "auto" ]; then
  case "$FORCE" in
    de4dotEx|de4dotex) candidates=(de4dotEx) ;;
    netreactorslayer|NETReactorSlayer) candidates=(netreactorslayer) ;;
    de4dot-cex) candidates=(de4dot-cex) ;;
    de4dot) candidates=(de4dot) ;;
    asmresolver|asmresolver-clean) candidates=(asmresolver) ;;
    *) echo "unknown DEOBFUSCATOR_TOOL: $FORCE" >&2; exit 2 ;;
  esac
elif [ "$hint" = ".NET Reactor" ]; then
  candidates=(netreactorslayer de4dotEx de4dot asmresolver)
elif [ "$hint" = "ConfuserEx" ]; then
  candidates=(de4dotEx de4dot-cex de4dot asmresolver)
else
  candidates=(de4dotEx de4dot-cex de4dot asmresolver)
fi

# Verify at least one candidate in the chain is installed
any_installed=0
for c in "${candidates[@]}"; do
  case "$c" in
    custom) [ "$has_custom" -eq 1 ] && any_installed=1 ;;
    de4dotEx) [ "$has_de4ex" -eq 1 ] && any_installed=1 ;;
    netreactorslayer) [ "$has_nrs" -eq 1 ] && any_installed=1 ;;
    de4dot-cex) [ "$has_cex" -eq 1 ] && any_installed=1 ;;
    de4dot) [ "$has_de4" -eq 1 ] && any_installed=1 ;;
    asmresolver) [ "$has_asmr" -eq 1 ] && any_installed=1 ;;
  esac
done
[ "$any_installed" -eq 1 ] || exit 127

mkdir -p "$(dirname "$outfile")" "$OUT/deobfuscated"
rm -f "$outfile"

tool=FAILED
for c in "${candidates[@]}"; do
  rc=0
  case "$c" in
    custom) run_custom || rc=$? ;;
    de4dotEx) run_de4dotex || rc=$? ;;
    netreactorslayer) run_netreactorslayer || rc=$? ;;
    de4dot-cex) run_de4dot_cex || rc=$? ;;
    de4dot) run_de4dot || rc=$? ;;
    asmresolver) run_asmresolver || rc=$? ;;
  esac
  if [ "$rc" -eq 0 ]; then
    tool="$c"
    break
  fi
done

[ -s "$errfile" ] || rm -f "$errfile"
printf "%s\t%s\t%s\n" "$rel" "$tool" "${hint:--}" >> "$OUT/deobfuscated/_log.tsv"
[ "$tool" != FAILED ]
