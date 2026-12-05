"""Tests for bundle unpackers (.NET Single-File, PyInstaller, Node SEA, NSIS/Inno)."""
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import (
    make_dotnet_singlefile,
    make_elf,
    make_node_sea_elf,
    make_pe,
    make_pyinstaller_bundle,
)

import classify  # noqa: E402
import unpackers  # noqa: E402


def test_extract_dotnet_singlefile_uncompressed_and_compressed(tmp_path):
    dll = make_pe(machine=0x014C, pe64=False, clr_flags=1)
    native = make_elf(bits=64, machine=0x3E)
    cfg = b'{"runtimeOptions":{}}'

    # Uncompressed v6 bundle + path-traversal guard
    sf1 = tmp_path / 'MyApp.exe'
    sf1.write_bytes(make_dotnet_singlefile([
        ('MyApp.dll', dll, 1),
        ('sub/libnative.so', native, 2),
        ('MyApp.deps.json', cfg, 3),
        ('../../evil.dll', dll, 1),
    ], pe=True, major=6, compress=False))
    assert classify.classify_file(str(sf1)) == ('bundle', '0x8664', 'DOTNET-SINGLEFILE-PE')

    out1 = tmp_path / 'out1'
    cnt1 = unpackers.extract_dotnet_singlefile(str(sf1), str(out1))
    assert cnt1 == 3
    assert (out1 / 'MyApp.dll').read_bytes() == dll
    assert (out1 / 'sub' / 'libnative.so').read_bytes() == native
    assert (out1 / 'MyApp.deps.json').read_bytes() == cfg
    assert not (tmp_path / 'evil.dll').exists()

    # Compressed v6 bundle
    sf2 = tmp_path / 'CompApp'
    sf2.write_bytes(make_dotnet_singlefile([
        ('Comp.dll', dll, 1),
    ], pe=False, major=6, compress=True))
    out2 = tmp_path / 'out2'
    cnt2 = unpackers.extract_dotnet_singlefile(str(sf2), str(out2))
    assert cnt2 == 1
    assert (out2 / 'Comp.dll').read_bytes() == dll


def test_extract_pyinstaller_scripts_and_binaries(tmp_path):
    # Raw marshaled code object body (starts with TYPE_CODE 0xe3)
    code_body = b'\xe3' + b'\x00' * 32
    native_so = make_elf(bits=64, machine=0x3E, extra=b'HELPER')

    bundle = tmp_path / 'pyapp'
    bundle.write_bytes(make_pyinstaller_bundle([
        ('main', code_body, b's', True),
        ('libhelper.so', native_so, b'b', True),
        ('../../escape.so', native_so, b'b', False),
    ], pe=False, pyver=312))
    assert classify.classify_file(str(bundle)) == ('bundle', '0x3e', 'PYINSTALLER-ELF')

    out = tmp_path / 'pyi_out'
    cnt = unpackers.extract_pyinstaller(str(bundle), str(out))
    assert cnt == 3
    # Entry script 'main' gets reconstructed with a valid .pyc header so classify.py detects it!
    pyc_path = out / 'main.pyc'
    assert pyc_path.is_file()
    assert classify.classify_file(str(pyc_path))[0] == 'pyc'
    assert (out / 'libhelper.so').read_bytes() == native_so
    assert not (tmp_path / 'escape.so').exists()


def test_extract_node_sea_elf(tmp_path):
    js = b'console.log("hello from node sea");\n'
    p = tmp_path / 'node_app'
    p.write_bytes(make_node_sea_elf(js))
    assert classify.classify_file(str(p)) == ('bundle', '0x3e', 'NODE-SEA-ELF')

    out = tmp_path / 'sea_out'
    cnt = unpackers.extract_node_sea(str(p), str(out))
    assert cnt == 1
    assert (out / 'sea_payload.js').read_bytes() == js


def test_extract_bundle_false_positive_returns_zero(tmp_path):
    # A normal PE that happens to contain the PyInstaller cookie bytes without a real CArchive
    fake = tmp_path / 'scanner.exe'
    fake.write_bytes(make_pe(machine=0x8664, overlay=b'MEI\x0c\x0b\x0a\x0b\x0e' + b'not a real cookie'))
    cnt, status = unpackers.extract_bundle(str(fake), 'PYINSTALLER-PE', str(tmp_path / 'out'))
    assert cnt == 0
    assert status == 'not_a_bundle'


def test_extract_bundle_nsis_and_inno_missing_tool_and_success(tmp_path, monkeypatch):
    # Test missing-tool detection with empty PATH
    fake_bin = tmp_path / 'empty_bin'
    fake_bin.mkdir()
    monkeypatch.setenv('PATH', str(fake_bin))

    nsis = tmp_path / 'setup.exe'
    nsis.write_bytes(make_pe(overlay=b'\xef\xbe\xad\xdeNullsoftInst'))
    cnt, status = unpackers.extract_bundle(str(nsis), 'NSIS-PE', str(tmp_path / 'nsis_out'))
    assert cnt == 0 and status == 'missing_tool:7z'

    inno = tmp_path / 'inno.exe'
    inno.write_bytes(make_pe(overlay=b'Inno Setup Setup Data'))
    cnt2, status2 = unpackers.extract_bundle(str(inno), 'INNO-PE', str(tmp_path / 'inno_out'))
    assert cnt2 == 0 and status2 == 'missing_tool:innoextract'

    # Now provide fake 7z and verify extraction succeeds
    z7 = fake_bin / '7z'
    z7.write_text('''#!/bin/bash
outdir=""
for a in "$@"; do
  case "$a" in -o*) outdir="${a#-o}" ;; esac
done
mkdir -p "$outdir"
echo "payload" > "$outdir/app.bin"
''')
    z7.chmod(z7.stat().st_mode | stat.S_IEXEC)
    cnt3, status3 = unpackers.extract_bundle(str(nsis), 'NSIS-PE', str(tmp_path / 'nsis_out2'))
    assert status3 == 'ok' and cnt3 == 1
    assert (tmp_path / 'nsis_out2' / 'app.bin').is_file()


def test_extract_appimage_static_unsquashfs(tmp_path, monkeypatch):
    from tests.fixtures import make_appimage

    ai = tmp_path / 'demo.AppImage'
    ai.write_bytes(make_appimage(machine=0x3E, appimage_type=2, sqfs_offset=8192))

    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    monkeypatch.setenv('PATH', str(fake_bin))

    # Without unsquashfs -> reports missing_tool:unsquashfs (never executes the AppImage!)
    cnt0, st0 = unpackers.extract_bundle(str(ai), 'APPIMAGE-ELF', str(tmp_path / 'out0'))
    assert cnt0 == 0 and st0 == 'missing_tool:unsquashfs'

    # With fake unsquashfs -> receives -o 8192 and extracts payload
    unsq = fake_bin / 'unsquashfs'
    unsq.write_text('''#!/bin/bash
off=""; outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) off="$2"; shift 2 ;;
    -d) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ "$off" = "8192" ] || { echo "wrong offset: $off" >&2; exit 2; }
/bin/mkdir -p "$outdir/usr/bin"
echo "extracted" > "$outdir/usr/bin/app"
''')
    unsq.chmod(unsq.stat().st_mode | stat.S_IEXEC)
    cnt1, st1 = unpackers.extract_bundle(str(ai), 'APPIMAGE-ELF', str(tmp_path / 'out1'))
    assert st1 == 'ok' and cnt1 == 1
    assert (tmp_path / 'out1' / 'usr' / 'bin' / 'app').is_file()
