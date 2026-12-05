"""Tests for multi-format binary classification (Tier 1 + Tier 2)."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import (
    make_appimage,
    make_ar_archive,
    make_asar,
    make_coff_obj,
    make_dex,
    make_elf,
    make_fat_macho,
    make_java_class,
    make_lua,
    make_macho,
    make_pe,
    make_pyc,
    make_wasm,
    make_zip,
)

import classify  # noqa: E402


# --- Existing PE & ELF behavior ---

def test_classify_pe_variants(tmp_path):
    p_native = tmp_path / 'native.exe'
    p_native.write_bytes(make_pe(machine=0x8664, pe64=True))
    assert classify.classify_file(str(p_native)) == ('native', '0x8664', 'PE32+')

    p_managed = tmp_path / 'managed.dll'
    p_managed.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1))
    assert classify.classify_file(str(p_managed)) == ('managed', '0x14c', 'PE32')

    p_mixed = tmp_path / 'mixed.dll'
    p_mixed.write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=0))
    assert classify.classify_file(str(p_mixed)) == ('mixed', '0x14c', 'PE32')

    p_r2r = tmp_path / 'r2r.dll'
    p_r2r.write_bytes(make_pe(machine=0x7ABD, pe64=False, clr_flags=0, ready_to_run=True))
    assert classify.classify_file(str(p_r2r)) == ('managed', '0x7abd', 'PE32')

    p_dos = tmp_path / 'dos_only.bin'
    p_dos.write_bytes(b'MZ' + b'\x00' * 128)
    assert classify.classify_file(str(p_dos)) is None


def test_classify_elf_variants(tmp_path):
    p_x64 = tmp_path / 'app'
    p_x64.write_bytes(make_elf(bits=64, endian='<', etype=2, machine=0x3E))
    assert classify.classify_file(str(p_x64)) == ('elf', '0x3e', 'ELF64-EXEC')

    p_pru = tmp_path / 'fw.out'
    p_pru.write_bytes(make_elf(bits=32, endian='<', etype=2, machine=0x90))
    assert classify.classify_file(str(p_pru)) == ('elf', '0x90', 'ELF32-EXEC')

    p_be = tmp_path / 'mips.so'
    p_be.write_bytes(make_elf(bits=32, endian='>', etype=3, machine=0x08))
    assert classify.classify_file(str(p_be)) == ('elf', '0x8', 'ELF32-DYN')


# --- Tier 1: Mach-O & Fat/Universal ---

def test_classify_macho_thin(tmp_path):
    p_x64 = tmp_path / 'tool_x64'
    p_x64.write_bytes(make_macho(bits=64, endian='<', cputype=0x01000007, filetype=2))
    assert classify.classify_file(str(p_x64)) == ('macho', '0x1000007', 'MachO64-EXEC')

    p_arm64 = tmp_path / 'libfoo.dylib'
    p_arm64.write_bytes(make_macho(bits=64, endian='<', cputype=0x0100000C, filetype=6))
    assert classify.classify_file(str(p_arm64)) == ('macho', '0x100000c', 'MachO64-DYLIB')

    p_arm32 = tmp_path / 'old_ios'
    p_arm32.write_bytes(make_macho(bits=32, endian='<', cputype=0x0000000C, filetype=2))
    assert classify.classify_file(str(p_arm32)) == ('macho', '0xc', 'MachO32-EXEC')

    p_ppc = tmp_path / 'ppc_be'
    p_ppc.write_bytes(make_macho(bits=32, endian='>', cputype=0x00000012, filetype=2))
    assert classify.classify_file(str(p_ppc)) == ('macho', '0x12', 'MachO32-EXEC')


def test_classify_macho_fat_and_disambiguate_java_class(tmp_path):
    s_x64 = make_macho(bits=64, endian='<', cputype=0x01000007, filetype=2)
    s_arm = make_macho(bits=64, endian='<', cputype=0x0100000C, filetype=2)

    p_fat32 = tmp_path / 'universal'
    p_fat32.write_bytes(make_fat_macho([(0x01000007, 3, s_x64), (0x0100000C, 0, s_arm)], fat64=False))
    assert classify.classify_file(str(p_fat32)) == ('macho_fat', '-', 'MachO-FAT')

    p_fat64 = tmp_path / 'universal64'
    p_fat64.write_bytes(make_fat_macho([(0x01000007, 3, s_x64)], fat64=True))
    assert classify.classify_file(str(p_fat64)) == ('macho_fat', '-', 'MachO-FAT64')

    # Java .class also starts with 0xCAFEBABE — must classify as jvm, NOT macho_fat!
    p_cls = tmp_path / 'Main.class'
    p_cls.write_bytes(make_java_class(major=65, minor=0))
    assert classify.classify_file(str(p_cls)) == ('jvm', '-', 'CLASS-v65')

    p_cls_preview = tmp_path / 'Preview.class'
    p_cls_preview.write_bytes(make_java_class(major=65, minor=65535))
    assert classify.classify_file(str(p_cls_preview)) == ('jvm', '-', 'CLASS-v65')


# --- Tier 1: Java & Android (.jar/.war/.ear/.dex/.apk) ---

def test_classify_jvm_and_android_archives(tmp_path):
    p_jar = tmp_path / 'lib.jar'
    make_zip(p_jar, {'META-INF/MANIFEST.MF': b'Manifest-Version: 1.0\n', 'com/app/Main.class': make_java_class()})
    assert classify.classify_file(str(p_jar)) == ('jvm', '-', 'JAR')

    p_war = tmp_path / 'web.war'
    make_zip(p_war, {'WEB-INF/web.xml': b'<web-app/>', 'WEB-INF/classes/A.class': make_java_class()})
    assert classify.classify_file(str(p_war)) == ('jvm', '-', 'WAR')

    p_apk = tmp_path / 'app.apk'
    make_zip(p_apk, {'AndroidManifest.xml': b'\x03\x00\x08\x00', 'classes.dex': make_dex()})
    assert classify.classify_file(str(p_apk)) == ('android', '-', 'APK')

    p_plain_zip = tmp_path / 'docs.zip'
    make_zip(p_plain_zip, {'readme.txt': b'hello world'})
    assert classify.classify_file(str(p_plain_zip)) is None

    p_dex = tmp_path / 'classes.dex'
    p_dex.write_bytes(make_dex(b'039'))
    assert classify.classify_file(str(p_dex)) == ('android', '-', 'DEX-039')

    p_odex = tmp_path / 'boot.odex'
    p_odex.write_bytes(make_dex(b'036', odex=True))
    assert classify.classify_file(str(p_odex)) == ('android', '-', 'ODEX-036')


# --- Tier 1: COFF .obj & ar archives (.a / .lib) ---

def test_classify_coff_obj(tmp_path):
    p_x64 = tmp_path / 'foo.obj'
    p_x64.write_bytes(make_coff_obj(machine=0x8664))
    assert classify.classify_file(str(p_x64)) == ('coff', '0x8664', 'COFF-OBJ')

    p_x86 = tmp_path / 'bar.obj'
    p_x86.write_bytes(make_coff_obj(machine=0x014C))
    assert classify.classify_file(str(p_x86)) == ('coff', '0x14c', 'COFF-OBJ')

    p_arm64 = tmp_path / 'baz.obj'
    p_arm64.write_bytes(make_coff_obj(machine=0xAA64))
    assert classify.classify_file(str(p_arm64)) == ('coff', '0xaa64', 'COFF-OBJ')

    # Random binary starting with 0x64 0x86 must not false-positive as COFF
    p_junk = tmp_path / 'junk.bin'
    p_junk.write_bytes(b'\x64\x86\xff\xff' + b'\xaa' * 100)
    assert classify.classify_file(str(p_junk)) is None


def test_classify_ar_archives_vs_deb(tmp_path):
    p_a = tmp_path / 'libmath.a'
    p_a.write_bytes(make_ar_archive([
        ('add.o', make_elf(bits=64, etype=1, machine=0x3E)),
        ('sub.o', make_elf(bits=64, etype=1, machine=0x3E)),
    ]))
    assert classify.classify_file(str(p_a)) == ('archive', '-', 'AR-ELF')

    p_lib = tmp_path / 'mylib.lib'
    p_lib.write_bytes(make_ar_archive([
        ('foo.obj', make_coff_obj(machine=0x8664)),
    ]))
    assert classify.classify_file(str(p_lib)) == ('archive', '-', 'AR-COFF')

    p_mac = tmp_path / 'libmac.a'
    p_mac.write_bytes(make_ar_archive([
        ('bar.o', make_macho(bits=64, cputype=0x0100000C, filetype=1)),
    ], style='bsd'))
    assert classify.classify_file(str(p_mac)) == ('archive', '-', 'AR-MACHO')

    # Debian .deb is also an `ar` archive, must NOT be classified as object archive!
    p_deb = tmp_path / 'pkg.deb'
    p_deb.write_bytes(make_ar_archive([
        ('debian-binary', b'2.0\n'),
        ('control.tar.gz', b'\x1f\x8b\x08\x00'),
        ('data.tar.gz', b'\x1f\x8b\x08\x00'),
    ]))
    assert classify.classify_file(str(p_deb)) is None


# --- Tier 2: WebAssembly, Python .pyc, Lua, Electron .asar, Bundles ---

def test_classify_wasm_pyc_lua_asar(tmp_path):
    p_wasm = tmp_path / 'mod.wasm'
    p_wasm.write_bytes(make_wasm(1))
    assert classify.classify_file(str(p_wasm)) == ('wasm', '-', 'WASM-v1')

    p_pyc = tmp_path / 'script.pyc'
    p_pyc.write_bytes(make_pyc(magic_num=3531))
    res_pyc = classify.classify_file(str(p_pyc))
    assert res_pyc is not None and res_pyc[0] == 'pyc' and res_pyc[2].startswith('PYC-')

    # Plain CRLF text must NOT false-positive as .pyc
    p_txt = tmp_path / 'notes.txt'
    p_txt.write_bytes(b'Hi\r\nThis is just a normal text file with CRLF.\r\n')
    assert classify.classify_file(str(p_txt)) is None

    p_lua = tmp_path / 'init.luac'
    p_lua.write_bytes(make_lua(0x54))
    assert classify.classify_file(str(p_lua)) == ('lua', '-', 'LUA-5.4')

    p_asar = tmp_path / 'app.asar'
    p_asar.write_bytes(make_asar({'index.js': b'console.log(1);'}))
    assert classify.classify_file(str(p_asar)) == ('asar', '-', 'ASAR')


def test_classify_packaged_bundles(tmp_path):
    p_pyi_pe = tmp_path / 'pyi_app.exe'
    p_pyi_pe.write_bytes(make_pe(machine=0x8664, overlay=b'\x00' * 32 + b'MEI\x0c\x0b\x0a\x0b\x0e' + b'\x00' * 24))
    assert classify.classify_file(str(p_pyi_pe)) == ('bundle', '0x8664', 'PYINSTALLER-PE')

    p_pyi_elf = tmp_path / 'pyi_linux'
    p_pyi_elf.write_bytes(make_elf(bits=64, machine=0x3E, extra=b'\x00' * 32 + b'MEI\x0c\x0b\x0a\x0b\x0e' + b'\x00' * 24))
    assert classify.classify_file(str(p_pyi_elf)) == ('bundle', '0x3e', 'PYINSTALLER-ELF')

    p_nsis = tmp_path / 'setup_nsis.exe'
    p_nsis.write_bytes(make_pe(machine=0x014C, pe64=False, overlay=b'\x00' * 16 + b'\xef\xbe\xad\xdeNullsoftInst' + b'\x00' * 32))
    assert classify.classify_file(str(p_nsis)) == ('bundle', '0x14c', 'NSIS-PE')

    p_inno = tmp_path / 'setup_inno.exe'
    p_inno.write_bytes(make_pe(machine=0x014C, pe64=False, overlay=b'\x00' * 16 + b'Inno Setup Setup Data (6.2.0)' + b'\x00' * 32))
    assert classify.classify_file(str(p_inno)) == ('bundle', '0x14c', 'INNO-PE')

    dotnet_sig = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
    p_sf = tmp_path / 'singlefile.exe'
    p_sf.write_bytes(make_pe(machine=0x8664, overlay=b'\x00' * 16 + dotnet_sig + b'\x00' * 32))
    assert classify.classify_file(str(p_sf)) == ('bundle', '0x8664', 'DOTNET-SINGLEFILE-PE')

    p_sea = tmp_path / 'node_app.exe'
    p_sea.write_bytes(make_pe(machine=0x8664, overlay=b'\x00' * 16 + b'NODE_SEA_BLOB' + b'\x00' * 32))
    assert classify.classify_file(str(p_sea)) == ('bundle', '0x8664', 'NODE-SEA-PE')

    p_ai2 = tmp_path / 'wine.AppImage'
    p_ai2.write_bytes(make_appimage(machine=0x3E, appimage_type=2))
    assert classify.classify_file(str(p_ai2)) == ('bundle', '0x3e', 'APPIMAGE-ELF')

    p_ai1 = tmp_path / 'old.AppImage'
    p_ai1.write_bytes(make_appimage(machine=0x3E, appimage_type=1))
    assert classify.classify_file(str(p_ai1)) == ('bundle', '0x3e', 'APPIMAGE-ELF')


def test_cli_skips_symlinks_and_skip_dir(tmp_path):
    (tmp_path / 'keep').mkdir()
    (tmp_path / 'decompiled').mkdir()
    (tmp_path / 'keep' / 'a.wasm').write_bytes(make_wasm())
    (tmp_path / 'decompiled' / 'b.wasm').write_bytes(make_wasm())
    os.symlink(str(tmp_path / 'keep' / 'a.wasm'), str(tmp_path / 'keep' / 'link.wasm'))

    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.check_output(
        [sys.executable, '-I', os.path.join(repo, 'classify.py'), '--skip-dir', str(tmp_path / 'decompiled'), str(tmp_path)],
        text=True,
    )
    lines = [l for l in out.strip().splitlines() if l]
    assert len(lines) == 1
    assert lines[0].endswith('\tkeep/a.wasm')
