#!/usr/bin/env python3
"""Pure-Python unpackers for binary containers (Fat Mach-O, ar archives, Electron ASAR).

CLI usage:
  unpackers.py fat  <input> <out_dir>   # prints TSV: relpath<TAB>kind<TAB>machine<TAB>format
  unpackers.py ar   <input> <out_dir>   # prints TSV: relpath<TAB>kind<TAB>machine<TAB>format
  unpackers.py asar <input> <out_dir>   # prints count of extracted files
"""
import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify  # noqa: E402

MACHO_CPU_NAMES = {
    0x00000007: 'i386',
    0x01000007: 'x86_64',
    0x0000000C: 'arm',
    0x0100000C: 'arm64',
    0x0200000C: 'arm64_32',
    0x00000012: 'ppc',
    0x01000012: 'ppc64',
}


def _safe_filename(name, fallback='member.bin'):
    """Convert an untrusted archive member name into a safe single-component filename."""
    # Take only the final path component across both POSIX and Windows separators
    base = name.replace('\\', '/').rstrip('/').split('/')[-1]
    base = re.sub(r'[^A-Za-z0-9._+-]', '_', base)
    if not base or base in ('.', '..'):
        return fallback
    return base


def _unique_name(used, name):
    if name not in used:
        used.add(name)
        return name
    stem, ext = os.path.splitext(name)
    idx = 1
    while True:
        cand = f'{stem}_{idx}{ext}'
        if cand not in used:
            used.add(cand)
            return cand
        idx += 1


def extract_fat_macho(path, out_dir):
    """Extract architecture slices from a 32-bit or 64-bit Universal/Fat Mach-O binary."""
    file_size = os.path.getsize(path)
    os.makedirs(out_dir, exist_ok=True)
    stem = _safe_filename(os.path.basename(path), fallback='slice')
    results = []
    used = set()

    with open(path, 'rb') as fh:
        hdr = fh.read(8)
        if len(hdr) < 8:
            return results
        magic_be = struct.unpack_from('>I', hdr, 0)[0]
        fat_specs = {
            0xCAFEBABE: (False, '>'),
            0xBEBAFECA: (False, '<'),
            0xCAFEBABF: (True, '>'),
            0xBFBAFECA: (True, '<'),
        }
        spec = fat_specs.get(magic_be)
        if not spec:
            return results
        fat64, endian = spec
        nfat = struct.unpack_from(endian + 'I', hdr, 4)[0]
        if not (1 <= nfat <= 32):
            return results
        entry_size = 32 if fat64 else 20
        hdr_end = 8 + nfat * entry_size
        table = fh.read(nfat * entry_size)
        if len(table) < nfat * entry_size:
            return results

        for i in range(nfat):
            off = i * entry_size
            if fat64:
                cputype, _sub, slice_off, slice_size = struct.unpack_from(endian + 'IIQQ', table, off)
            else:
                cputype, _sub, slice_off, slice_size = struct.unpack_from(endian + 'IIII', table, off)
            if slice_size == 0 or slice_off < hdr_end or slice_off + slice_size > file_size:
                continue
            fh.seek(slice_off)
            data = fh.read(slice_size)
            arch_label = MACHO_CPU_NAMES.get(cputype, f'cpu_{cputype:x}')
            out_name = _unique_name(used, f'{stem}.{arch_label}')
            out_path = os.path.join(out_dir, out_name)
            with open(out_path, 'wb') as out_fh:
                out_fh.write(data)
            info = classify.classify_file(out_path)
            if info and info[0] == 'macho':
                results.append((out_name, info[0], info[1], info[2]))
            else:
                os.unlink(out_path)

    return results


def extract_ar_archive(path, out_dir):
    """Extract ELF, COFF, and Mach-O object members from a GNU/BSD/Windows `ar` archive."""
    file_size = os.path.getsize(path)
    os.makedirs(out_dir, exist_ok=True)
    results = []
    used = set()
    gnu_longnames = b''

    with open(path, 'rb') as fh:
        if fh.read(8) != b'!<arch>\n':
            return results
        pos = 8
        while pos + 60 <= file_size:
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

            skip = 0
            if raw_name == '//':
                fh.seek(data_pos)
                gnu_longnames = fh.read(member_size)
                pos = data_pos + member_size + (member_size % 2)
                continue
            elif raw_name.startswith('#1/'):
                try:
                    skip = int(raw_name[3:])
                except ValueError:
                    skip = 0
                fh.seek(data_pos)
                name = fh.read(skip).rstrip(b'\x00').decode('latin1')
            elif raw_name.startswith('/') and len(raw_name) > 1 and raw_name[1:].isdigit():
                off = int(raw_name[1:])
                end = gnu_longnames.find(b'\n', off)
                if end == -1:
                    end = len(gnu_longnames)
                name = gnu_longnames[off:end].decode('latin1').rstrip('/\r')
            else:
                name = raw_name.rstrip('/') if raw_name != '/' else '/'

            payload_size = member_size - skip
            if name not in classify.AR_SPECIAL_NAMES and payload_size >= 20:
                fh.seek(data_pos + skip)
                data = fh.read(payload_size)
                safe_name = _unique_name(used, _safe_filename(name, fallback='member.o'))
                out_path = os.path.join(out_dir, safe_name)
                with open(out_path, 'wb') as out_fh:
                    out_fh.write(data)
                info = classify.classify_file(out_path)
                if info and info[0] in ('elf', 'coff', 'macho'):
                    results.append((safe_name, info[0], info[1], info[2]))
                else:
                    os.unlink(out_path)

            pos = data_pos + member_size + (member_size % 2)

    return results


def extract_asar(path, out_dir):
    """Extract files from an Electron .asar archive safely (rejecting path traversal)."""
    file_size = os.path.getsize(path)
    out_root = os.path.realpath(out_dir)
    os.makedirs(out_root, exist_ok=True)

    with open(path, 'rb') as fh:
        hdr = fh.read(16)
        if len(hdr) < 16:
            return 0
        p0, hdr_size, p2, json_len = struct.unpack_from('<IIII', hdr, 0)
        if p0 != 4 or hdr_size < 12 or p2 != hdr_size - 4 or json_len < 4 or 16 + json_len > file_size:
            return 0
        base_offset = 8 + hdr_size
        meta = json.loads(fh.read(json_len).decode('utf-8'))
        if not isinstance(meta, dict) or not isinstance(meta.get('files'), dict):
            return 0

        extracted = 0

        def walk(node, rel_parts):
            nonlocal extracted
            files = node.get('files')
            if not isinstance(files, dict):
                return
            for name, entry in files.items():
                if not isinstance(entry, dict):
                    continue
                if not name or name in ('.', '..') or '/' in name or '\\' in name or '\x00' in name:
                    continue
                next_parts = rel_parts + [name]
                if 'files' in entry:
                    walk(entry, next_parts)
                else:
                    if entry.get('unpacked') or 'offset' not in entry or 'size' not in entry:
                        continue
                    try:
                        off = int(entry['offset'])
                        size = int(entry['size'])
                    except (TypeError, ValueError):
                        continue
                    if off < 0 or size < 0 or base_offset + off + size > file_size:
                        continue
                    dest = os.path.realpath(os.path.join(out_root, *next_parts))
                    if not (dest == out_root or dest.startswith(out_root + os.sep)):
                        continue
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    fh.seek(base_offset + off)
                    with open(dest, 'wb') as out_fh:
                        remaining = size
                        while remaining > 0:
                            chunk = fh.read(min(remaining, 1024 * 1024))
                            if not chunk:
                                break
                            out_fh.write(chunk)
                            remaining -= len(chunk)
                    extracted += 1

        walk(meta, [])
        return extracted


PYINSTALLER_PYVER_TO_MAGIC = {
    27: 62211,
    36: 3379, 306: 3379,
    37: 3394, 307: 3394,
    38: 3413, 308: 3413,
    39: 3425, 309: 3425,
    310: 3439,
    311: 3495,
    312: 3531,
    313: 3571,
    314: 3627,
}


def _safe_relpath_strict(rel_path, out_root):
    """Resolve rel_path strictly inside out_root; return None if it attempts traversal."""
    norm = rel_path.replace('\\', '/')
    if not norm or norm.startswith('/') or '\x00' in norm:
        return None
    parts = [p for p in norm.split('/') if p]
    if not parts or any(p in ('.', '..') or ':' in p for p in parts):
        return None
    dest = os.path.realpath(os.path.join(out_root, *parts))
    if not (dest == out_root or dest.startswith(out_root + os.sep)):
        return None
    return dest


def _safe_relpath_neutralize(rel_path, out_root, fallback='entry.bin'):
    """Neutralize any traversal components while keeping safe relative subdirectories."""
    norm = rel_path.replace('\\', '/')
    parts = []
    for p in norm.split('/'):
        if not p or p in ('.', '..'):
            continue
        clean = re.sub(r'[^A-Za-z0-9._+-]', '_', p)
        if clean and clean not in ('.', '..'):
            parts.append(clean)
    if not parts:
        parts = [fallback]
    dest = os.path.realpath(os.path.join(out_root, *parts))
    if not (dest == out_root or dest.startswith(out_root + os.sep)):
        return os.path.join(out_root, fallback)
    return dest


def _read_7bit_int(fh):
    val = 0
    shift = 0
    for _ in range(5):
        b = fh.read(1)
        if not b:
            return None
        byte = b[0]
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val
        shift += 7
    return None


def _read_7bit_str(fh):
    length = _read_7bit_int(fh)
    if length is None or length < 0 or length > 4096:
        return None
    raw = fh.read(length)
    if len(raw) < length:
        return None
    return raw.decode('utf-8', errors='replace')


def extract_dotnet_singlefile(path, out_dir):
    """Extract embedded files from a .NET Single-File bundle (v1/v2/v6+, compressed or raw)."""
    file_size = os.path.getsize(path)
    sig = classify.DOTNET_SINGLEFILE_SIG
    out_root = os.path.realpath(out_dir)

    with open(path, 'rb') as fh:
        # Search tail (last 512 KiB) first, then head (first 512 KiB) for the 32-byte bundle marker
        tail_len = min(file_size, 512 * 1024)
        fh.seek(file_size - tail_len)
        tail = fh.read(tail_len)
        idx = tail.rfind(sig)
        if idx != -1:
            sig_pos = (file_size - tail_len) + idx
        else:
            head_len = min(file_size, 512 * 1024)
            fh.seek(0)
            head = fh.read(head_len)
            idx = head.rfind(sig)
            if idx == -1:
                return 0
            sig_pos = idx

        if sig_pos < 8:
            return 0
        fh.seek(sig_pos - 8)
        hdr_off = struct.unpack('<q', fh.read(8))[0]
        if hdr_off <= 0 or hdr_off >= file_size - 12:
            return 0

        fh.seek(hdr_off)
        hdr = fh.read(12)
        if len(hdr) < 12:
            return 0
        major, _minor, file_count = struct.unpack('<IIi', hdr)
        if not (1 <= major <= 20) or not (1 <= file_count <= 50000):
            return 0
        bundle_id = _read_7bit_str(fh)
        if bundle_id is None:
            return 0
        if major >= 2:
            if len(fh.read(40)) < 40:  # deps(16) + rtcfg(16) + flags(8)
                return 0

        entries = []
        for _ in range(file_count):
            if major >= 6:
                raw_e = fh.read(25)
                if len(raw_e) < 25:
                    return 0
                off, size, csize, _ftype = struct.unpack('<qqqB', raw_e)
            else:
                raw_e = fh.read(17)
                if len(raw_e) < 17:
                    return 0
                off, size, _ftype = struct.unpack('<qqB', raw_e)
                csize = 0
            rel_path = _read_7bit_str(fh)
            if rel_path is None:
                return 0
            entries.append((off, size, csize, rel_path))

        os.makedirs(out_root, exist_ok=True)
        extracted = 0
        for off, size, csize, rel_path in entries:
            dest = _safe_relpath_strict(rel_path, out_root)
            if not dest:
                continue
            read_len = csize if csize > 0 else size
            if off < 0 or read_len < 0 or off + read_len > file_size:
                continue
            fh.seek(off)
            raw = fh.read(read_len)
            if csize > 0:
                try:
                    data = zlib.decompress(raw)
                except zlib.error:
                    continue
            else:
                data = raw
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, 'wb') as out_fh:
                out_fh.write(data)
            extracted += 1
        return extracted


def extract_pyinstaller(path, out_dir):
    """Extract scripts (.pyc) and native binaries from a PyInstaller CArchive bundle."""
    file_size = os.path.getsize(path)
    magic = classify.PYINSTALLER_COOKIE
    out_root = os.path.realpath(out_dir)

    with open(path, 'rb') as fh:
        tail_len = min(file_size, 128 * 1024)
        fh.seek(file_size - tail_len)
        tail = fh.read(tail_len)
        idx = tail.rfind(magic)
        if idx == -1:
            return 0
        cookie_pos = (file_size - tail_len) + idx
        rem = file_size - cookie_pos
        if rem >= 88:
            cookie_len = 88
            fh.seek(cookie_pos)
            _m, pkg_len, toc_off, toc_len, pyver, _pylib = struct.unpack('!8sIIII64s', fh.read(88))
        elif rem >= 24:
            cookie_len = 24
            fh.seek(cookie_pos)
            _m, pkg_len, toc_off, toc_len, pyver = struct.unpack('!8sIIII', fh.read(24))
        else:
            return 0

        archive_end = cookie_pos + cookie_len
        archive_start = archive_end - pkg_len
        if archive_start < 0 or toc_off >= pkg_len or toc_len == 0 or toc_off + toc_len > pkg_len:
            return 0

        fh.seek(archive_start + toc_off)
        toc_data = fh.read(toc_len)
        if len(toc_data) < toc_len:
            return 0

        os.makedirs(out_root, exist_ok=True)
        pyc_magic = PYINSTALLER_PYVER_TO_MAGIC.get(pyver, 3531)
        pos = 0
        extracted = 0
        while pos + 18 <= len(toc_data):
            entry_len, dpos, clen, _ulen, cflag, typecode = struct.unpack_from('!IIIIBB', toc_data, pos)
            if entry_len < 19 or pos + entry_len > len(toc_data):
                break
            raw_name = toc_data[pos + 18:pos + entry_len].split(b'\x00', 1)[0]
            name = raw_name.decode('utf-8', errors='replace')
            pos += entry_len

            if not name or dpos + clen > pkg_len:
                continue
            fh.seek(archive_start + dpos)
            raw = fh.read(clen)
            if cflag == 1:
                try:
                    data = zlib.decompress(raw)
                except zlib.error:
                    continue
            else:
                data = raw

            tc = chr(typecode)
            if tc in ('s', 'm', 'M'):
                if not name.endswith('.pyc'):
                    name = name + '.pyc'
                # Entry scripts ('s') lack the .pyc header; prepend a valid 16-byte Python 3 header
                if tc == 's' and (len(data) < 4 or data[2:4] != b'\r\n'):
                    data = struct.pack('<H', pyc_magic) + b'\r\n' + b'\x00' * 12 + data
            elif tc == 'z':
                if not name.endswith('.pyz'):
                    name = name + '.pyz'

            dest = _safe_relpath_neutralize(name, out_root, fallback=f'entry_{extracted}.bin')
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, 'wb') as out_fh:
                out_fh.write(data)
            extracted += 1

        return extracted


def extract_node_sea(path, out_dir):
    """Extract embedded NODE_SEA_BLOB note payload from a Node Single Executable Application."""
    file_size = os.path.getsize(path)
    marker = b'NODE_SEA_BLOB\x00'
    out_root = os.path.realpath(out_dir)

    with open(path, 'rb') as fh:
        # Read file in overlapping chunks to find ELF note header preceding NODE_SEA_BLOB\0
        chunk_size = 4 * 1024 * 1024
        pos = 0
        found_pos = -1
        while pos < file_size:
            fh.seek(pos)
            buf = fh.read(chunk_size + len(marker) + 16)
            if not buf:
                break
            idx = buf.find(marker)
            if idx != -1:
                found_pos = pos + idx
                break
            if pos + chunk_size >= file_size:
                break
            pos += chunk_size

        if found_pos < 12:
            return 0
        fh.seek(found_pos - 12)
        namesz, descsz, _ntype = struct.unpack('<III', fh.read(12))
        if namesz not in (13, 14) or descsz <= 0:
            return 0
        name_padded = (namesz + 3) & ~3
        desc_off = found_pos + name_padded
        if desc_off + descsz > file_size:
            return 0

        fh.seek(desc_off)
        payload = fh.read(descsz)
        os.makedirs(out_root, exist_ok=True)
        try:
            payload.decode('utf-8')
            fname = 'sea_payload.js'
        except UnicodeDecodeError:
            fname = 'sea_payload.bin'
        with open(os.path.join(out_root, fname), 'wb') as out_fh:
            out_fh.write(payload)
        return 1


def _find_appimage_squashfs_offset(path):
    """Locate the SquashFS superblock offset inside an AppImage without executing it."""
    file_size = os.path.getsize(path)
    if file_size < 64:
        return None
    with open(path, 'rb') as fh:
        hdr = fh.read(64)
        if len(hdr) < 52 or hdr[:4] != b'\x7fELF':
            return None
        ei_class = hdr[4]
        endian = '<' if hdr[5] == 1 else '>'
        elf_end = 0
        if ei_class == 2 and len(hdr) >= 64:
            e_shoff = struct.unpack_from(endian + 'Q', hdr, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + 'HH', hdr, 58)
            if e_shoff > 0 and e_shnum > 0:
                elf_end = e_shoff + e_shentsize * e_shnum
        elif ei_class == 1 and len(hdr) >= 52:
            e_shoff = struct.unpack_from(endian + 'I', hdr, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + 'HH', hdr, 46)
            if e_shoff > 0 and e_shnum > 0:
                elf_end = e_shoff + e_shentsize * e_shnum

        # Fast path: AppImage Type 2 appends SquashFS directly at the end of the ELF runtime
        if 0 < elf_end < file_size - 4:
            fh.seek(elf_end)
            if fh.read(4) in (b'hsqs', b'sqsh'):
                return elf_end

        # Fallback scan from end of ELF (or 4096) for SquashFS superblock magic
        start_pos = max(4096, elf_end) if elf_end < file_size else 4096
        chunk_size = 4 * 1024 * 1024
        pos = start_pos
        fallback_off = None
        while pos < file_size:
            fh.seek(pos)
            buf = fh.read(chunk_size + 64)
            if not buf:
                break
            search_limit = min(len(buf), chunk_size)
            for magic, sq_end in ((b'hsqs', '<'), (b'sqsh', '>')):
                idx = buf.find(magic, 0, search_limit)
                while idx != -1:
                    cand = pos + idx
                    if fallback_off is None:
                        fallback_off = cand
                    if idx + 32 <= len(buf):
                        s_major, s_minor = struct.unpack_from(sq_end + 'HH', buf, idx + 28)
                        if s_major == 4 and s_minor == 0:
                            return cand
                    idx = buf.find(magic, idx + 1, search_limit)
            if pos + chunk_size >= file_size:
                break
            pos += chunk_size
        return fallback_off


def extract_appimage(path, out_dir):
    """Statically unpack an AppImage via unsquashfs -o <offset> (never executes the AppImage)."""
    tool = shutil.which('unsquashfs')
    if not tool:
        return (0, 'missing_tool:unsquashfs')
    sqfs_off = _find_appimage_squashfs_offset(path)
    if sqfs_off is None:
        return (0, 'not_a_bundle')
    os.makedirs(out_dir, exist_ok=True)
    proc = subprocess.run(
        [tool, '-f', '-o', str(sqfs_off), '-d', out_dir, path],
        capture_output=True,
    )
    cnt = _count_files(out_dir)
    if cnt > 0:
        return (cnt, 'ok')
    return (0, 'not_a_bundle' if proc.returncode != 0 else 'not_a_bundle')


def _count_files(root):
    total = 0
    for _, _, fs in os.walk(root):
        total += len(fs)
    return total


def extract_bundle(path, fmt, out_dir):
    """Dispatch bundle extraction by fmt. Returns (extracted_file_count, status)."""
    if fmt.startswith('APPIMAGE'):
        return extract_appimage(path, out_dir)

    if fmt.startswith('DOTNET-SINGLEFILE'):
        cnt = extract_dotnet_singlefile(path, out_dir)
        return (cnt, 'ok' if cnt > 0 else 'not_a_bundle')

    if fmt.startswith('PYINSTALLER'):
        cnt = extract_pyinstaller(path, out_dir)
        return (cnt, 'ok' if cnt > 0 else 'not_a_bundle')

    if fmt.startswith('NODE-SEA'):
        cnt = extract_node_sea(path, out_dir)
        return (cnt, 'ok' if cnt > 0 else 'not_a_bundle')

    if fmt.startswith('NSIS'):
        tool = shutil.which('7z') or shutil.which('7zz')
        if not tool:
            return (0, 'missing_tool:7z')
        os.makedirs(out_dir, exist_ok=True)
        proc = subprocess.run([tool, 'x', '-y', f'-o{out_dir}', path], capture_output=True)
        cnt = _count_files(out_dir) if proc.returncode == 0 else 0
        return (cnt, 'ok' if cnt > 0 else 'not_a_bundle')

    if fmt.startswith('INNO'):
        tool = shutil.which('innoextract')
        if not tool:
            return (0, 'missing_tool:innoextract')
        os.makedirs(out_dir, exist_ok=True)
        proc = subprocess.run([tool, '--silent', '--output-dir', out_dir, path], capture_output=True)
        cnt = _count_files(out_dir) if proc.returncode == 0 else 0
        return (cnt, 'ok' if cnt > 0 else 'not_a_bundle')

    return (0, 'not_a_bundle')


DOTNET_OBFUSCATOR_MARKERS = [
    (b'ConfuserEx', 'ConfuserEx'),
    (b'Confuser.Core', 'ConfuserEx'),
    (b'DotfuscatorAttribute', 'Dotfuscator'),
    (b'SmartAssembly', 'SmartAssembly'),
    (b'BabelAttribute', 'Babel'),
    (b'CryptoObfuscator', 'CryptoObfuscator'),
    (b'Obfuscar', 'Obfuscar'),
    (b'.NET Reactor', '.NET Reactor'),
    (b'Eazfuscator.NET', 'Eazfuscator.NET'),
]


def is_upx_packed(path):
    """Lightweight static check for UPX packer signatures (PE sections UPX0/UPX1 or UPX! marker)."""
    try:
        file_size = os.path.getsize(path)
        if file_size < 64:
            return False
        with open(path, 'rb') as fh:
            head = fh.read(min(file_size, 16 * 1024))
            tail = b''
            if file_size > len(head):
                tail_len = min(file_size - len(head), 8 * 1024)
                fh.seek(file_size - tail_len)
                tail = fh.read(tail_len)
        for buf in (head, tail):
            if b'UPX!' in buf or b'UPX0\x00' in buf or b'UPX1\x00' in buf:
                return True
    except OSError:
        pass
    return False


def unpack_upx(src_path, dest_path):
    """Unpack a UPX-packed binary to dest_path without modifying src_path."""
    tool = shutil.which('upx')
    if not tool:
        return (False, 'missing_tool:upx')
    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    if os.path.exists(dest_path):
        os.unlink(dest_path)
    proc = subprocess.run([tool, '-d', '-q', '-o', dest_path, src_path], capture_output=True)
    if proc.returncode == 0 and os.path.isfile(dest_path) and os.path.getsize(dest_path) > 0:
        return (True, 'ok')
    if os.path.exists(dest_path):
        os.unlink(dest_path)
    return (False, 'failed')


def detect_dotnet_obfuscator(path):
    """Static heuristic check for common .NET obfuscator markers. Returns name or None."""
    try:
        file_size = os.path.getsize(path)
        with open(path, 'rb') as fh:
            # Scan first 512 KiB and last 256 KiB (attributes/metadata strings live here)
            head = fh.read(min(file_size, 512 * 1024))
            tail = b''
            if file_size > len(head):
                tail_len = min(file_size - len(head), 256 * 1024)
                fh.seek(file_size - tail_len)
                tail = fh.read(tail_len)
        for buf in (head, tail):
            for sig, name in DOTNET_OBFUSCATOR_MARKERS:
                if sig in buf:
                    return name
    except OSError:
        pass
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description='Unpack binary containers (Fat Mach-O, ar, ASAR, bundles).')
    ap.add_argument('kind', choices=['fat', 'ar', 'asar', 'bundle'])
    ap.add_argument('input', help='Path to container file')
    ap.add_argument('out_dir', help='Output directory')
    ap.add_argument('--format', dest='fmt', default='', help='Bundle format (for kind=bundle)')
    args = ap.parse_args(argv)

    if args.kind == 'fat':
        for rel, kind, mach, fmt in extract_fat_macho(args.input, args.out_dir):
            print(f'{rel}\t{kind}\t{mach}\t{fmt}')
    elif args.kind == 'ar':
        for rel, kind, mach, fmt in extract_ar_archive(args.input, args.out_dir):
            print(f'{rel}\t{kind}\t{mach}\t{fmt}')
    elif args.kind == 'asar':
        print(extract_asar(args.input, args.out_dir))
    elif args.kind == 'bundle':
        cnt, status = extract_bundle(args.input, args.fmt, args.out_dir)
        print(f'{cnt}\t{status}')


if __name__ == '__main__':
    main()
