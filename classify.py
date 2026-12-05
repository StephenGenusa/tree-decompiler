#!/usr/bin/env python3
"""Inventory binary files under a directory, reading only headers and lightweight signatures.

Output TSV: kind machine format size relpath
  kind:
    native    Native PE (Windows)
    managed   Managed .NET PE (ILONLY or ReadyToRun)
    mixed     Mixed-mode .NET PE (managed IL + native code)
    elf       ELF (Linux / embedded)
    macho     Thin Mach-O (macOS / iOS)
    macho_fat Universal / Fat Mach-O (multiple architecture slices)
    coff      Raw COFF object file (.obj)
    archive   ar static library containing ELF/COFF objects (.a / .lib)
    jvm       Java bytecode (.class, .jar, .war, .ear)
    android   Android bytecode/package (.dex, .odex, .apk)
    wasm      WebAssembly module (.wasm)
    pyc       Python bytecode (.pyc)
    lua       Lua bytecode (.luac)
    asar      Electron ASAR archive (.asar)
    bundle    Packaged native wrapper/installer (PyInstaller, .NET Single-File, NSIS, Inno, Node SEA, AppImage)

Symlinks are skipped: in an extracted Linux rootfs they often point at absolute paths, which would
resolve to the HOST's files.
"""
import argparse
import json
import os
import struct
import sys
import zipfile

ELF_TYPES = {1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE'}

MACHO_TYPES = {
    1: 'OBJ',
    2: 'EXEC',
    3: 'FVMLIB',
    4: 'CORE',
    5: 'PRELOAD',
    6: 'DYLIB',
    7: 'DYLINKER',
    8: 'BUNDLE',
    9: 'DYLIB_STUB',
    10: 'DSYM',
    11: 'KEXT',
}

KNOWN_COFF_MACHINES = {
    0x014C,  # i386
    0x0166,  # MIPS
    0x01A2,  # SH3
    0x01A6,  # SH4
    0x01C0,  # ARM
    0x01C4,  # ARMNT / Thumb-2
    0x01F0,  # PowerPC
    0x0200,  # IA64
    0x0EBC,  # EBC
    0x5032,  # RISC-V 32
    0x5064,  # RISC-V 64
    0x5128,  # RISC-V 128
    0x8664,  # AMD64
    0xAA64,  # ARM64
}

# Python .pyc magic ranges (inclusive) -> human version label
PYC_RANGES = [
    (62161, 62211, '2.7'),
    (3000, 3131, '3.0'),
    (3141, 3151, '3.1'),
    (3160, 3180, '3.2'),
    (3190, 3230, '3.3'),
    (3250, 3310, '3.4'),
    (3320, 3351, '3.5'),
    (3360, 3379, '3.6'),
    (3390, 3394, '3.7'),
    (3400, 3413, '3.8'),
    (3420, 3425, '3.9'),
    (3430, 3439, '3.10'),
    (3450, 3495, '3.11'),
    (3500, 3531, '3.12'),
    (3550, 3571, '3.13'),
    (3600, 3650, '3.14'),
]

DOTNET_SINGLEFILE_SIG = bytes.fromhex(
    '8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae'
)
PYINSTALLER_COOKIE = b'MEI\x0c\x0b\x0a\x0b\x0e'
NSIS_SIG = b'\xef\xbe\xad\xdeNullsoftInst'
INNO_SIG = b'Inno Setup Setup Data'
NODE_SEA_SIG = b'NODE_SEA_BLOB'

AR_SPECIAL_NAMES = {
    '/', '//', '__.SYMDEF', '__.SYMDEF SORTED', '__.SYMDEF_64', '__.SYMDEF_64 SORTED',
}


def _scan_bundle_signature(fh, file_size, suffix):
    """Check head and tail chunks of a native PE/ELF for known self-extracting bundle markers."""
    chunks = []
    head_len = min(file_size, 512 * 1024)
    fh.seek(0)
    chunks.append(fh.read(head_len))
    if file_size > head_len:
        tail_len = min(file_size - head_len, 128 * 1024)
        fh.seek(file_size - tail_len)
        chunks.append(fh.read(tail_len))

    for buf in chunks:
        if PYINSTALLER_COOKIE in buf:
            return f'PYINSTALLER-{suffix}'
        if DOTNET_SINGLEFILE_SIG in buf:
            return f'DOTNET-SINGLEFILE-{suffix}'
        if suffix == 'PE' and NSIS_SIG in buf:
            return 'NSIS-PE'
        if suffix == 'PE' and INNO_SIG in buf:
            return 'INNO-PE'
        if NODE_SEA_SIG in buf:
            return f'NODE-SEA-{suffix}'
    return None


def _classify_elf(h, fh, file_size):
    if len(h) < 20 or h[:4] != b'\x7fELF':
        return None
    bits = {1: 'ELF32', 2: 'ELF64'}.get(h[4], 'ELF?')
    endian = '<' if h[5] == 1 else '>'
    etype, mach = struct.unpack_from(endian + 'HH', h, 16)
    if h[8:11] in (b'AI\x01', b'AI\x02'):
        return ('bundle', hex(mach), 'APPIMAGE-ELF')
    bundle = _scan_bundle_signature(fh, file_size, 'ELF')
    if bundle:
        return ('bundle', hex(mach), bundle)
    return ('elf', hex(mach), f'{bits}-{ELF_TYPES.get(etype, etype)}')


def _classify_pe(h, fh, file_size):
    if h[:2] != b'MZ' or len(h) < 0x40:
        return None
    pe = struct.unpack_from('<I', h, 0x3C)[0]
    if pe + 0x200 > len(h):
        if pe >= file_size:
            return None
        fh.seek(0)
        h = fh.read(pe + 0x400)
    if h[pe:pe + 4] != b'PE\x00\x00':
        return None
    mach = struct.unpack_from('<H', h, pe + 4)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', h, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112)
    nrva = struct.unpack_from('<I', h, dd - 4)[0]
    clr = struct.unpack_from('<I', h, dd + 14 * 8)[0] if nrva > 14 else 0
    kind = 'native'
    if clr:
        ns = struct.unpack_from('<H', h, pe + 6)[0]
        so = opt + struct.unpack_from('<H', h, pe + 20)[0]
        sections = [struct.unpack_from('<IIII', h, so + i * 40 + 8) for i in range(ns)]

        def read_rva(rva, n):
            for vs, va, _, raw in sections:
                if va <= rva < va + max(vs, 1):
                    fh.seek(rva - va + raw)
                    return fh.read(n)
            return b''

        cor = read_rva(clr, 72)  # IMAGE_COR20_HEADER
        flags = struct.unpack_from('<I', cor, 16)[0] if len(cor) >= 20 else 1
        native_hdr = struct.unpack_from('<I', cor, 64)[0] if len(cor) >= 68 else 0
        if native_hdr and read_rva(native_hdr, 4) == b'RTR\x00':
            flags |= 1
        kind = 'managed' if flags & 1 else 'mixed'
    else:
        bundle = _scan_bundle_signature(fh, file_size, 'PE')
        if bundle:
            return ('bundle', hex(mach), bundle)
    fmt = 'PE32+' if magic == 0x20B else 'PE32'
    return (kind, hex(mach), fmt)


def _classify_macho_thin(h):
    if len(h) < 28:
        return None
    magic = h[:4]
    specs = {
        b'\xfe\xed\xfa\xce': (32, '>'),
        b'\xce\xfa\xed\xfe': (32, '<'),
        b'\xfe\xed\xfa\xcf': (64, '>'),
        b'\xcf\xfa\xed\xfe': (64, '<'),
    }
    spec = specs.get(magic)
    if not spec:
        return None
    bits, endian = spec
    cputype, _cpusubtype, filetype = struct.unpack_from(endian + 'III', h, 4)
    ft = MACHO_TYPES.get(filetype, str(filetype))
    return ('macho', hex(cputype), f'MachO{bits}-{ft}')


def _is_valid_fat_macho(h, file_size):
    """Validate Mach-O Fat header (32/64) to distinguish cleanly from Java .class (both 0xCAFEBABE)."""
    if len(h) < 8:
        return None
    magic_be = struct.unpack_from('>I', h, 0)[0]
    fat_specs = {
        0xCAFEBABE: (False, '>'),
        0xBEBAFECA: (False, '<'),
        0xCAFEBABF: (True, '>'),
        0xBFBAFECA: (True, '<'),
    }
    spec = fat_specs.get(magic_be)
    if not spec:
        return None
    fat64, endian = spec
    nfat = struct.unpack_from(endian + 'I', h, 4)[0]
    if not (1 <= nfat <= 32):
        return None
    entry_size = 32 if fat64 else 20
    hdr_end = 8 + nfat * entry_size
    if file_size < hdr_end or len(h) < hdr_end:
        return None
    for i in range(nfat):
        off = 8 + i * entry_size
        if fat64:
            cputype, _sub, slice_off, slice_size = struct.unpack_from(endian + 'IIQQ', h, off)
        else:
            cputype, _sub, slice_off, slice_size = struct.unpack_from(endian + 'IIII', h, off)
        if cputype == 0 or slice_size == 0 or slice_off < hdr_end or slice_off + slice_size > file_size:
            return None
    return 'MachO-FAT64' if fat64 else 'MachO-FAT'


def _classify_cafebabe(h, file_size):
    fat_fmt = _is_valid_fat_macho(h, file_size)
    if fat_fmt:
        return ('macho_fat', '-', fat_fmt)
    if len(h) >= 8 and h[:4] == b'\xca\xfe\xba\xbe':
        _minor, major = struct.unpack_from('>HH', h, 4)
        if 45 <= major <= 120:
            return ('jvm', '-', f'CLASS-v{major}')
    return None


def _classify_dex(h):
    if len(h) >= 8 and h[:4] in (b'dex\n', b'dey\n') and h[4:7].isdigit() and h[7] == 0:
        ver = h[4:7].decode('ascii')
        prefix = 'ODEX' if h[:4] == b'dey\n' else 'DEX'
        return ('android', '-', f'{prefix}-{ver}')
    return None


def _classify_zip_archive(path):
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError):
        return None
    if 'AndroidManifest.xml' in names or any(n == 'classes.dex' or n.endswith('.dex') for n in names):
        return ('android', '-', 'APK')
    has_class = any(n.endswith('.class') for n in names)
    if has_class:
        if any(n.startswith('WEB-INF/') for n in names):
            return ('jvm', '-', 'WAR')
        if 'META-INF/application.xml' in names:
            return ('jvm', '-', 'EAR')
        return ('jvm', '-', 'JAR')
    return None


def _is_coff_obj(h, file_size):
    if len(h) < 60:
        return None
    mach, nsec, _ts, sym_ptr, nsym, opt_sz, _chars = struct.unpack_from('<HHIIIHH', h, 0)
    if mach not in KNOWN_COFF_MACHINES:
        return None
    if not (1 <= nsec <= 1024) or opt_sz != 0:
        return None
    if 20 + nsec * 40 > file_size:
        return None
    if sym_ptr != 0 and sym_ptr + nsym * 18 > file_size:
        return None
    sec_name = h[20:28].rstrip(b'\x00')
    if not sec_name or not all(0x20 <= b <= 0x7E for b in sec_name):
        return None
    return ('coff', hex(mach), 'COFF-OBJ')


def _classify_ar_archive(fh, file_size):
    fh.seek(8)
    kinds = set()
    pos = 8
    inspected = 0
    while pos + 60 <= file_size and inspected < 64:
        fh.seek(pos)
        hdr = fh.read(60)
        if len(hdr) < 60 or hdr[58:60] != b'`\n':
            break
        raw_name = hdr[:16].decode('latin1').rstrip(' ')
        try:
            member_size = int(hdr[48:58].decode('ascii').strip())
        except ValueError:
            break
        data_pos = pos + 60
        if data_pos + member_size > file_size:
            break

        # Handle BSD #1/<len> extended filename prefix inside member data
        skip = 0
        if raw_name.startswith('#1/'):
            try:
                skip = int(raw_name[3:])
            except ValueError:
                skip = 0
            fh.seek(data_pos)
            name = fh.read(skip).rstrip(b'\x00').decode('latin1')
        else:
            name = raw_name.rstrip('/') if raw_name not in ('/', '//') else raw_name

        if name not in AR_SPECIAL_NAMES and member_size - skip >= 20:
            inspected += 1
            fh.seek(data_pos + skip)
            sample = fh.read(min(member_size - skip, 128))
            if sample[:4] == b'\x7fELF':
                kinds.add('ELF')
            elif _classify_macho_thin(sample):
                kinds.add('MACHO')
            elif _is_coff_obj(sample, member_size - skip):
                kinds.add('COFF')
            if len(kinds) > 1:
                return ('archive', '-', 'AR-MIXED')

        pos = data_pos + member_size + (member_size % 2)

    if len(kinds) > 1:
        return ('archive', '-', 'AR-MIXED')
    if len(kinds) == 1:
        return ('archive', '-', f'AR-{next(iter(kinds))}')
    return None


def _classify_wasm(h):
    if len(h) >= 8 and h[:4] == b'\x00asm':
        ver = struct.unpack_from('<I', h, 4)[0]
        if 1 <= ver <= 16:
            return ('wasm', '-', f'WASM-v{ver}')
    return None


def _classify_lua(h):
    if len(h) >= 12 and h[:4] == b'\x1bLua':
        ver = h[4]
        major, minor = ver >> 4, ver & 0x0F
        if 4 <= major <= 6:
            return ('lua', '-', f'LUA-{major}.{minor}')
    return None


def _classify_asar(h, fh, file_size):
    if len(h) < 20:
        return None
    p0, hdr_size, p2, json_len = struct.unpack_from('<IIII', h, 0)
    if p0 != 4 or hdr_size < 12 or p2 != hdr_size - 4:
        return None
    if json_len < 4 or json_len > p2 - 4 or 16 + json_len > file_size or json_len > 64 * 1024 * 1024:
        return None
    if h[16:17] != b'{':
        return None
    try:
        if 16 + json_len <= len(h):
            raw_json = h[16:16 + json_len]
        else:
            fh.seek(16)
            raw_json = fh.read(json_len)
        meta = json.loads(raw_json.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
        return None
    if isinstance(meta, dict) and isinstance(meta.get('files'), dict):
        return ('asar', '-', 'ASAR')
    return None


def _classify_pyc(h):
    if len(h) < 17 or h[2:4] != b'\r\n':
        return None
    magic_num = struct.unpack_from('<H', h, 0)[0]
    ver = None
    for lo, hi, label in PYC_RANGES:
        if lo <= magic_num <= hi:
            ver = label
            break
    if not ver:
        return None
    # Verify marshal TYPE_CODE ('c' = 0x63 or FLAG_REF|'c' = 0xe3) after the 8/12/16-byte header
    code_offsets = (8,) if ver in ('2.7', '3.0', '3.1', '3.2') else (12,) if ver in ('3.3', '3.4', '3.5', '3.6') else (16,)
    if any(off < len(h) and h[off] in (0x63, 0xE3) for off in code_offsets):
        return ('pyc', '-', f'PYC-{ver}')
    return None


def classify_file(path):
    """Classify a single file by header/signature. Returns (kind, machine, fmt) or None."""
    try:
        file_size = os.path.getsize(path)
        if file_size < 8:
            return None
        with open(path, 'rb') as fh:
            h = fh.read(4096)
            if not h:
                return None

            res = _classify_elf(h, fh, file_size)
            if res:
                return res

            res = _classify_pe(h, fh, file_size)
            if res:
                return res

            res = _classify_macho_thin(h)
            if res:
                return res

            res = _classify_cafebabe(h, file_size)
            if res:
                return res

            res = _classify_dex(h)
            if res:
                return res

            if h[:4] == b'PK\x03\x04':
                return _classify_zip_archive(path)

            res = _classify_wasm(h)
            if res:
                return res

            res = _classify_lua(h)
            if res:
                return res

            if h[:8] == b'!<arch>\n':
                return _classify_ar_archive(fh, file_size)

            res = _classify_asar(h, fh, file_size)
            if res:
                return res

            res = _classify_pyc(h)
            if res:
                return res

            res = _is_coff_obj(h, file_size)
            if res:
                return res
    except (OSError, struct.error):
        return None
    return None


def walk_and_classify(root, skip_dirs=()):
    skip_set = set()
    for d in skip_dirs:
        skip_set.add(os.path.abspath(d))
        skip_set.add(os.path.realpath(d))

    for dp, ds, fs in os.walk(root):
        if skip_set:
            ds[:] = [
                d for d in sorted(ds)
                if os.path.abspath(os.path.join(dp, d)) not in skip_set
                and os.path.realpath(os.path.join(dp, d)) not in skip_set
            ]
        else:
            ds.sort()
        for f in sorted(fs):
            p = os.path.join(dp, f)
            if os.path.islink(p):
                continue
            r = classify_file(p)
            if r:
                kind, mach, fmt = r
                yield kind, mach, fmt, os.path.getsize(p), os.path.relpath(p, root)


def main(argv=None):
    ap = argparse.ArgumentParser(description='Inventory supported binaries under a directory.')
    ap.add_argument('root', help='Directory to scan')
    ap.add_argument('--skip-dir', action='append', default=[], help='Directory path to skip while walking')
    args = ap.parse_args(argv)
    for kind, mach, fmt, size, rel in walk_and_classify(args.root, args.skip_dir):
        print(f'{kind}\t{mach}\t{fmt}\t{size}\t{rel}')


if __name__ == '__main__':
    main()
