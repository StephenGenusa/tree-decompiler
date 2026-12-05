"""Tests for UPX native packer unpacking and opt-in .NET DLL deobfuscation."""
import os
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import make_elf, make_pe

import unpackers  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_tool(bin_dir, name, body):
    p = bin_dir / name
    p.write_text('#!/bin/bash\n' + body + '\n')
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def test_is_upx_packed_and_unpack_upx(tmp_path, monkeypatch):
    normal_pe = tmp_path / 'normal.dll'
    normal_pe.write_bytes(make_pe(machine=0x8664, pe64=True))
    assert not unpackers.is_upx_packed(str(normal_pe))

    packed_pe = tmp_path / 'packed.dll'
    packed_pe.write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'UPX0\x00\x00\x00\x00UPX!'))
    assert unpackers.is_upx_packed(str(packed_pe))

    packed_elf = tmp_path / 'packed_elf'
    packed_elf.write_bytes(make_elf(bits=64, machine=0x3E, extra=b'\x00' * 16 + b'UPX!' + b'\x00' * 16))
    assert unpackers.is_upx_packed(str(packed_elf))

    # Missing upx tool -> returns missing_tool:upx
    empty_bin = tmp_path / 'empty_bin'
    empty_bin.mkdir()
    monkeypatch.setenv('PATH', str(empty_bin))
    ok, status = unpackers.unpack_upx(str(packed_pe), str(tmp_path / 'out' / 'packed.dll'))
    assert not ok and status == 'missing_tool:upx'

    # With fake upx present -> unpacks to dest without modifying original
    orig_bytes = packed_pe.read_bytes()
    make_tool(empty_bin, 'upx', '''
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) src="$1"; shift ;;
  esac
done
printf "UNPACKED_CONTENT" > "$out"
''')
    dest = tmp_path / 'out' / 'packed.dll'
    ok2, status2 = unpackers.unpack_upx(str(packed_pe), str(dest))
    assert ok2 and status2 == 'ok'
    assert dest.read_bytes() == b'UNPACKED_CONTENT'
    assert packed_pe.read_bytes() == orig_bytes  # original untouched!


def test_detect_dotnet_obfuscator(tmp_path):
    clean = tmp_path / 'Clean.dll'
    clean.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1))
    assert unpackers.detect_dotnet_obfuscator(str(clean)) is None

    confuser = tmp_path / 'Obf.dll'
    confuser.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'\x00ConfuserEx v1.0.0\x00'))
    assert unpackers.detect_dotnet_obfuscator(str(confuser)) == 'ConfuserEx'

    dotf = tmp_path / 'Dotf.dll'
    dotf.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'DotfuscatorAttribute'))
    assert unpackers.detect_dotnet_obfuscator(str(dotf)) == 'Dotfuscator'

    smart = tmp_path / 'Smart.dll'
    smart.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'Powered by SmartAssembly'))
    assert unpackers.detect_dotnet_obfuscator(str(smart)) == 'SmartAssembly'


def test_deobfuscate_dotnet_backend_and_dotnet_integration(tmp_path):
    src = tmp_path / 'src'
    out = tmp_path / 'out'
    bin_dir = tmp_path / 'bin'
    fake_home = tmp_path / 'fake_home'
    src.mkdir()
    bin_dir.mkdir()
    fake_home.mkdir()

    dll_bytes = make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'OBFUSCATED_MARKER')
    (src / 'Obf.dll').write_bytes(dll_bytes)

    base_env = {'PATH': f'{bin_dir}:/usr/bin:/bin', 'HOME': str(fake_home), 'LC_ALL': 'C'}

    # 1. deobfuscate_dotnet.sh exits 127 when no deobfuscator is installed
    r_miss = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out), 'Obf.dll'],
        env=base_env, capture_output=True, text=True,
    )
    assert r_miss.returncode == 127

    # 2. With fake de4dot + ilspycmd:
    #    - DEOBFUSCATE=0 (default): ilspycmd receives ORIGINAL src/Obf.dll
    #    - DEOBFUSCATE=1: de4dot creates out/deobfuscated/Obf.dll and ilspycmd receives CLEANED copy!
    make_tool(bin_dir, 'de4dot', '''
infile=""; outfile=""
while [ $# -gt 0 ]; do
  case "$1" in
    -f) infile="$2"; shift 2 ;;
    -o) outfile="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf "CLEANED_BY_DE4DOT" > "$outfile"
''')
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""; target=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    -p|-il) shift ;;
    *) target="$1"; shift ;;
  esac
done
mkdir -p "$outdir"
if grep -q "CLEANED_BY_DE4DOT" "$target"; then
  echo "class Deobfuscated {}" > "$outdir/Out.cs"
else
  echo "class Original {}" > "$outdir/Out.cs"
fi
''')

    # Default (DEOBFUSCATE unset / 0): must NOT run de4dot
    out_default = tmp_path / 'out_default'
    r_def = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out_default), 'Obf.dll'],
        env=base_env, capture_output=True, text=True,
    )
    assert r_def.returncode == 0, r_def.stderr
    assert 'class Original' in (out_default / 'csharp' / 'Obf' / 'Out.cs').read_text()
    assert not (out_default / 'deobfuscated').exists()

    # Opt-in DEOBFUSCATE=1: runs de4dot first and passes cleaned file to ilspycmd
    out_deob = tmp_path / 'out_deob'
    r_deob = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out_deob), 'Obf.dll'],
        env=dict(base_env, DEOBFUSCATE='1'), capture_output=True, text=True,
    )
    assert r_deob.returncode == 0, r_deob.stderr
    assert (out_deob / 'deobfuscated' / 'Obf.dll').read_bytes() == b'CLEANED_BY_DE4DOT'
    assert 'class Deobfuscated' in (out_deob / 'csharp' / 'Obf' / 'Out.cs').read_text()
    assert (src / 'Obf.dll').read_bytes() == dll_bytes  # original untouched!

    # Custom DOTNET_DEOBFUSCATOR template also works
    out_custom = tmp_path / 'out_custom'
    r_cust = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out_custom), 'Obf.dll'],
        env=dict(base_env, DOTNET_DEOBFUSCATOR='cp {in} {out}'), capture_output=True, text=True,
    )
    assert r_cust.returncode == 0, r_cust.stderr
    assert (out_custom / 'deobfuscated' / 'Obf.dll').read_bytes() == dll_bytes


def test_deobfuscate_smart_routing_de4dotex_netreactorslayer_confuserex_asmresolver(tmp_path):
    src = tmp_path / 'src'
    bin_dir = tmp_path / 'bin'
    fake_home = tmp_path / 'fake_home'
    src.mkdir()
    bin_dir.mkdir()
    fake_home.mkdir()

    dll_bytes = make_pe(machine=0x014C, pe64=False, clr_flags=1)
    (src / 'Target.dll').write_bytes(dll_bytes)
    base_env = {'PATH': f'{bin_dir}:/usr/bin:/bin', 'HOME': str(fake_home), 'LC_ALL': 'C'}

    # Install fake de4dotEx, NETReactorSlayer.CLI, de4dot-cex, and asmresolver-clean
    make_tool(bin_dir, 'de4dotEx', '''
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf "BY_DE4DOTEX" > "$out"
''')
    make_tool(bin_dir, 'NETReactorSlayer.CLI', '''
infile="$1"
# Must receive --no-pause True so it never hangs waiting for keypress
case "$*" in
  *"--no-pause True"*) ;;
  *) echo "missing --no-pause True" >&2; exit 2 ;;
esac
stem="${infile%.*}"; ext="${infile##*.}"
printf "BY_NETREACTORSLAYER" > "${stem}_Slayed.${ext}"
''')
    make_tool(bin_dir, 'asmresolver-clean', '''
printf "BY_ASMRESOLVER" > "$2"
''')

    # 1. General / ConfuserEx hint -> prefers de4dotEx
    out_cex = tmp_path / 'out_cex'
    r1 = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out_cex), 'Target.dll', 'ConfuserEx'],
        env=base_env, capture_output=True, text=True,
    )
    assert r1.returncode == 0, r1.stderr
    assert (out_cex / 'deobfuscated' / 'Target.dll').read_bytes() == b'BY_DE4DOTEX'

    # 2. .NET Reactor hint -> routes to NETReactorSlayer.CLI (without modifying original!)
    out_nrs = tmp_path / 'out_nrs'
    r2 = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out_nrs), 'Target.dll', '.NET Reactor'],
        env=base_env, capture_output=True, text=True,
    )
    assert r2.returncode == 0, r2.stderr
    assert (out_nrs / 'deobfuscated' / 'Target.dll').read_bytes() == b'BY_NETREACTORSLAYER'
    assert (src / 'Target.dll').read_bytes() == dll_bytes
    assert not (src / 'Target_Slayed.dll').exists()

    # 3. Explicit DEOBFUSCATOR_TOOL=asmresolver -> forces asmresolver-clean
    out_asm = tmp_path / 'out_asm'
    r3 = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out_asm), 'Target.dll'],
        env=dict(base_env, DEOBFUSCATOR_TOOL='asmresolver'), capture_output=True, text=True,
    )
    assert r3.returncode == 0, r3.stderr
    assert (out_asm / 'deobfuscated' / 'Target.dll').read_bytes() == b'BY_ASMRESOLVER'

    # 4. If de4dotEx fails, automatically falls back to asmresolver-clean!
    make_tool(bin_dir, 'de4dotEx', 'exit 1')
    out_fb = tmp_path / 'out_fb'
    r4 = subprocess.run(
        [os.path.join(REPO, 'backends', 'deobfuscate_dotnet.sh'), str(src), str(out_fb), 'Target.dll'],
        env=base_env, capture_output=True, text=True,
    )
    assert r4.returncode == 0, r4.stderr
    assert (out_fb / 'deobfuscated' / 'Target.dll').read_bytes() == b'BY_ASMRESOLVER'
