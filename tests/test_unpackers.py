"""Tests for pure-Python container unpackers (Fat Mach-O, ar archives, Electron ASAR)."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import (
    make_ar_archive,
    make_asar,
    make_coff_obj,
    make_elf,
    make_fat_macho,
    make_macho,
)

import unpackers  # noqa: E402


def test_extract_fat_macho_32_and_64(tmp_path):
    s_x64 = make_macho(bits=64, endian='<', cputype=0x01000007, filetype=2, payload=b'\x90' * 32)
    s_arm64 = make_macho(bits=64, endian='<', cputype=0x0100000C, filetype=2, payload=b'\x1f\x20\x03\xd5' * 8)

    fat32 = tmp_path / 'mybin'
    fat32.write_bytes(make_fat_macho([(0x01000007, 3, s_x64), (0x0100000C, 0, s_arm64)], fat64=False))
    out32 = tmp_path / 'out32'
    res = unpackers.extract_fat_macho(str(fat32), str(out32))
    assert len(res) == 2
    by_mach = {mach: (rel, kind, fmt) for rel, kind, mach, fmt in res}
    assert by_mach['0x1000007'][1:] == ('macho', 'MachO64-EXEC')
    assert by_mach['0x100000c'][1:] == ('macho', 'MachO64-EXEC')
    assert (out32 / by_mach['0x1000007'][0]).read_bytes() == s_x64
    assert (out32 / by_mach['0x100000c'][0]).read_bytes() == s_arm64

    fat64 = tmp_path / 'mybin64'
    fat64.write_bytes(make_fat_macho([(0x0100000C, 0, s_arm64)], fat64=True))
    out64 = tmp_path / 'out64'
    res64 = unpackers.extract_fat_macho(str(fat64), str(out64))
    assert len(res64) == 1
    assert (out64 / res64[0][0]).read_bytes() == s_arm64


def test_extract_ar_gnu_longnames_duplicates_and_traversal(tmp_path):
    obj1 = make_elf(bits=64, etype=1, machine=0x3E, extra=b'OBJ1')
    obj2 = make_elf(bits=64, etype=1, machine=0x3E, extra=b'OBJ2')
    obj3 = make_coff_obj(machine=0x8664, payload=b'COFF3')
    evil = make_elf(bits=64, etype=1, machine=0x3E, extra=b'EVIL')

    ar_path = tmp_path / 'libtest.a'
    ar_path.write_bytes(make_ar_archive([
        ('/', b'\x00\x00\x00\x00'),  # symbol table, must be skipped
        ('very_long_object_member_name.o', obj1),
        ('dup.o', obj1),
        ('dup.o', obj2),  # duplicate member name inside archive
        ('win_part.obj', obj3),
        ('../../escape.o', evil),  # path traversal must be neutralized
        ('readme.txt', b'not an object file'),  # non-object must be skipped
    ], style='gnu'))

    out_dir = tmp_path / 'ar_out'
    res = unpackers.extract_ar_archive(str(ar_path), str(out_dir))
    assert len(res) == 5
    # Verify no file escaped out_dir
    assert not (tmp_path / 'escape.o').exists()
    extracted_bytes = [(out_dir / rel).read_bytes() for rel, _, _, _ in res]
    assert extracted_bytes.count(obj1) == 2
    assert obj2 in extracted_bytes
    assert obj3 in extracted_bytes
    assert evil in extracted_bytes
    kinds = {kind for _, kind, _, _ in res}
    assert kinds == {'elf', 'coff'}


def test_extract_ar_bsd_longnames(tmp_path):
    obj = make_macho(bits=64, endian='<', cputype=0x0100000C, filetype=1, payload=b'MACHO_OBJ')
    ar_path = tmp_path / 'libmac.a'
    ar_path.write_bytes(make_ar_archive([
        ('__.SYMDEF SORTED', b'\x00' * 16),
        ('super_long_bsd_macho_object_name.o', obj),
    ], style='bsd'))

    out_dir = tmp_path / 'bsd_out'
    res = unpackers.extract_ar_archive(str(ar_path), str(out_dir))
    assert len(res) == 1
    rel, kind, mach, fmt = res[0]
    assert rel == 'super_long_bsd_macho_object_name.o'
    assert (kind, mach, fmt) == ('macho', '0x100000c', 'MachO64-OBJ')
    assert (out_dir / rel).read_bytes() == obj


def test_extract_asar_nested_unpacked_and_traversal_guard(tmp_path):
    asar_path = tmp_path / 'app.asar'
    asar_path.write_bytes(make_asar({
        'package.json': b'{"name":"demo"}',
        'src': {
            'main.js': b'console.log("hi");',
            'native.node': {'__unpacked__': True, 'size': 1234},
        },
        '..': {
            'escaped.js': b'pwned',
        },
    }))

    out_dir = tmp_path / 'asar_out'
    count = unpackers.extract_asar(str(asar_path), str(out_dir))
    assert count == 2
    assert (out_dir / 'package.json').read_bytes() == b'{"name":"demo"}'
    assert (out_dir / 'src' / 'main.js').read_bytes() == b'console.log("hi");'
    assert not (tmp_path / 'escaped.js').exists()


def test_unpackers_cli(tmp_path):
    asar_path = tmp_path / 'app.asar'
    asar_path.write_bytes(make_asar({'a.js': b'1'}))
    out_dir = tmp_path / 'cli_out'
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = subprocess.check_output(
        [sys.executable, '-I', os.path.join(repo, 'unpackers.py'), 'asar', str(asar_path), str(out_dir)],
        text=True,
    )
    assert out.strip() == '1'
    assert (out_dir / 'a.js').read_bytes() == b'1'
