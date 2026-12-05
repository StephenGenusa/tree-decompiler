"""Shared binary fixture builders for tree-decompiler tests."""
import json
import struct
import zipfile
import zlib


def make_elf(bits=64, endian='<', etype=2, machine=0x3E, extra=b'', ident_pad=b''):
    ei_class = 2 if bits == 64 else 1
    ei_data = 1 if endian == '<' else 2
    pad = ident_pad[:8].ljust(8, b'\x00')
    ident = b'\x7fELF' + bytes([ei_class, ei_data, 1, 0]) + pad
    hdr = ident + struct.pack(endian + 'HHI', etype, machine, 1)
    hdr = hdr.ljust(64 if bits == 64 else 52, b'\x00')
    return hdr + extra


def make_appimage(machine=0x3E, appimage_type=2, sqfs_offset=8192):
    magic = b'AI\x02' if appimage_type == 2 else b'AI\x01'
    stub = make_elf(bits=64, machine=machine, ident_pad=magic)
    stub = stub.ljust(sqfs_offset, b'\x00')
    return stub + b'hsqs' + b'\x00' * 128


def make_pe(machine=0x8664, pe64=True, clr_flags=None, ready_to_run=False, overlay=b''):
    """Build a minimal valid PE32/PE32+ binary (native, managed, mixed, or ReadyToRun)."""
    pe_off = 0x80
    dos = bytearray(pe_off)
    dos[0:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, pe_off)

    opt_magic = 0x20B if pe64 else 0x10B
    dd_off_in_opt = 112 if pe64 else 96
    num_dd = 16
    opt_size = dd_off_in_opt + num_dd * 8
    num_sections = 1 if clr_flags is not None else 0

    coff = struct.pack('<HHIIIHH', machine, num_sections, 0, 0, 0, opt_size, 0x0002)
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, opt_magic)
    struct.pack_into('<I', opt, dd_off_in_opt - 4, num_dd)

    sec_table = b''
    sec_data = b''
    if clr_flags is not None:
        raw_off = 0x400
        va = 0x2000
        # CLR header (72 bytes) at va + 0, optional ReadyToRun header at va + 0x100
        struct.pack_into('<II', opt, dd_off_in_opt + 14 * 8, va, 72)
        sec_table = struct.pack('<8sIIIIIIHHI', b'.text\x00\x00\x00', 0x200, va, 0x200, raw_off, 0, 0, 0, 0, 0x60000020)
        cor = bytearray(0x200)
        struct.pack_into('<I', cor, 0, 72)
        struct.pack_into('<I', cor, 16, clr_flags)
        if ready_to_run:
            struct.pack_into('<II', cor, 64, va + 0x100, 16)
            cor[0x100:0x104] = b'RTR\x00'
        sec_data = bytes(cor)

    header = bytes(dos) + b'PE\x00\x00' + coff + bytes(opt) + sec_table
    if sec_data:
        header = header.ljust(0x400, b'\x00') + sec_data
    return header + overlay


def make_macho(bits=64, endian='<', cputype=0x01000007, cpusubtype=3, filetype=2, payload=b'\x90' * 16):
    if bits == 64:
        magic = 0xFEEDFACF if endian == '>' else 0xCFFAEDFE
        hdr = struct.pack('>I', magic) + struct.pack(endian + 'IIIIIII', cputype, cpusubtype, filetype, 0, 0, 0, 0)
    else:
        magic = 0xFEEDFACE if endian == '>' else 0xCEFAEDFE
        hdr = struct.pack('>I', magic) + struct.pack(endian + 'IIIIII', cputype, cpusubtype, filetype, 0, 0, 0)
    return hdr + payload


def make_fat_macho(slices, fat64=False):
    """Build a Universal/Fat Mach-O from list of (cputype, cpusubtype, slice_bytes)."""
    magic = 0xCAFEBABF if fat64 else 0xCAFEBABE
    entry_size = 32 if fat64 else 20
    header_len = 8 + entry_size * len(slices)
    offset = max(0x1000, ((header_len + 0xFFF) // 0x1000) * 0x1000)

    out = bytearray()
    out += struct.pack('>II', magic, len(slices))
    body = bytearray()
    cur = offset
    for cputype, cpusubtype, data in slices:
        if fat64:
            out += struct.pack('>IIQQII', cputype, cpusubtype, cur, len(data), 12, 0)
        else:
            out += struct.pack('>IIIII', cputype, cpusubtype, cur, len(data), 12)
        body += b'\x00' * (cur - (offset + len(body)))
        body += data
        cur = offset + ((len(body) + 0xFFF) // 0x1000) * 0x1000

    out += b'\x00' * (offset - len(out))
    out += body
    return bytes(out)


def make_java_class(major=65, minor=0):
    return struct.pack('>IHH', 0xCAFEBABE, minor, major) + b'\x00\x01\x00\x21' + b'\x00' * 16


def make_zip(path, entries):
    with zipfile.ZipFile(path, 'w') as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def make_dex(version=b'035', odex=False):
    magic = (b'dey\n' if odex else b'dex\n') + version + b'\x00'
    return magic + b'\x00' * 104


def make_coff_obj(machine=0x8664, section_name=b'.text\x00\x00\x00', payload=b'\xC3' * 16):
    num_sections = 1
    raw_off = 20 + 40
    hdr = struct.pack('<HHIIIHH', machine, num_sections, 0, 0, 0, 0, 0)
    sec = struct.pack('<8sIIIIIIHHI', section_name, len(payload), 0, len(payload), raw_off, 0, 0, 0, 0, 0x60000020)
    return hdr + sec + payload


def make_ar_archive(members, style='gnu'):
    """Build an `ar` static archive. members: list of (name, data_bytes)."""
    out = bytearray(b'!<arch>\n')
    longnames = bytearray()
    entries = []
    for name, data in members:
        if style == 'gnu' and len(name) > 15:
            off = len(longnames)
            longnames += (name + '/\n').encode('ascii')
            entries.append((f'/{off}', data))
        elif style == 'bsd' and (len(name) > 16 or '/' in name or ' ' in name):
            name_bytes = name.encode('ascii')
            # Pad name to 4-byte boundary for realism
            padded_len = (len(name_bytes) + 3) & ~3
            name_bytes = name_bytes.ljust(padded_len, b'\x00')
            entries.append((f'#1/{padded_len}', name_bytes + data))
        else:
            hdr_name = (name + '/') if style == 'gnu' and not name.startswith('/') else name
            entries.append((hdr_name, data))

    if longnames:
        entries.insert(0, ('//', bytes(longnames)))

    for hdr_name, data in entries:
        hdr = f'{hdr_name:<16}0           0     0     100644  {len(data):<10}`\n'.encode('ascii')
        assert len(hdr) == 60
        out += hdr + data
        if len(data) % 2 == 1:
            out += b'\n'
    return bytes(out)


def make_wasm(version=1):
    return b'\x00asm' + struct.pack('<I', version) + b'\x01\x04\x01\x60\x00\x00'


def make_pyc(magic_num=3531, body=b'\xe3' + b'\x00' * 32):
    # Python 3.7+ has 16-byte header: magic(2) + \r\n + flags(4) + mtime(4) + size(4)
    return struct.pack('<H', magic_num) + b'\r\n' + struct.pack('<III', 0, 0, 0) + body


def make_lua(version=0x54):
    return b'\x1bLua' + bytes([version, 0]) + b'\x19\x93\r\n\x1a\n' + b'\x00' * 16


def make_asar(files_dict):
    """Build a valid Electron .asar archive from nested dict {name: bytes | subdict}."""
    blobs = bytearray()

    def build_node(tree):
        node = {'files': {}}
        for k, v in tree.items():
            if isinstance(v, dict):
                if v.get('__unpacked__'):
                    node['files'][k] = {'size': v['size'], 'unpacked': True}
                else:
                    node['files'][k] = build_node(v)
            else:
                off = len(blobs)
                blobs.extend(v)
                node['files'][k] = {'size': len(v), 'offset': str(off)}
        return node

    meta = json.dumps(build_node(files_dict), separators=(',', ':')).encode('utf-8')
    # Align json pickle payload to 4 bytes
    aligned_len = (len(meta) + 3) & ~3
    meta_padded = meta.ljust(aligned_len, b'\x00')
    string_pickle_size = 4 + aligned_len
    header_size = 4 + string_pickle_size
    header = struct.pack('<IIII', 4, header_size, string_pickle_size, len(meta)) + meta_padded
    return header + bytes(blobs)


def _write_7bit_int(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _write_7bit_str(s):
    b = s.encode('utf-8')
    return _write_7bit_int(len(b)) + b


def make_dotnet_singlefile(entries, pe=True, major=6, compress=False):
    """Build a valid .NET Single-File bundle (PE or ELF AppHost + embedded files + v6 header + footer).

    entries: list of (rel_path, data_bytes, file_type_byte)
    """
    sig = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
    host = make_pe(machine=0x8664, pe64=True) if pe else make_elf(bits=64, machine=0x3E)
    buf = bytearray(host)
    # Pad host slightly
    buf += b'\x00' * 16

    file_records = []
    for rel_path, raw_data, ftype in entries:
        off = len(buf)
        if compress and major >= 6:
            comp = zlib.compress(raw_data)
            buf += comp
            file_records.append((off, len(raw_data), len(comp), ftype, rel_path))
        else:
            buf += raw_data
            file_records.append((off, len(raw_data), 0, ftype, rel_path))

    header_offset = len(buf)
    buf += struct.pack('<IIi', major, 0, len(file_records))
    buf += _write_7bit_str('test-bundle-id')
    if major >= 2:
        # deps_off, deps_sz, rtcfg_off, rtcfg_sz, flags
        buf += struct.pack('<qqqqQ', 0, 0, 0, 0, 0)

    for off, size, csize, ftype, rel_path in file_records:
        if major >= 6:
            buf += struct.pack('<qqqB', off, size, csize, ftype)
        else:
            buf += struct.pack('<qqB', off, size, ftype)
        buf += _write_7bit_str(rel_path)

    # Footer: int64 bundle_header_offset + 32-byte bundle signature
    buf += struct.pack('<q', header_offset) + sig
    return bytes(buf)


def make_pyinstaller_bundle(entries, pe=True, pyver=312):
    """Build a valid PyInstaller CArchive bundle (PE or ELF stub + PKG data + TOC + 88-byte cookie).

    entries: list of (name, data_bytes, typecode_bytes, compress_bool)
    """
    host = make_pe(machine=0x8664, pe64=True) if pe else make_elf(bits=64, machine=0x3E)
    archive = bytearray()
    toc = bytearray()

    for name, raw_data, typecode, compress in entries:
        pos = len(archive)
        if compress:
            payload = zlib.compress(raw_data)
            cflag = 1
        else:
            payload = raw_data
            cflag = 0
        archive += payload
        name_b = name.encode('utf-8') + b'\x00'
        # Align TOC entry to 16 bytes
        raw_len = 18 + len(name_b)
        entry_len = ((raw_len + 15) // 16) * 16
        toc += struct.pack('!IIIIBB', entry_len, pos, len(payload), len(raw_data), cflag, typecode[0])
        toc += name_b.ljust(entry_len - 18, b'\x00')

    toc_offset = len(archive)
    toc_len = len(toc)
    archive += toc
    cookie_len = 88
    pkg_len = len(archive) + cookie_len
    magic = b'MEI\x0c\x0b\x0a\x0b\x0e'
    pylib = b'libpython3.12.so'.ljust(64, b'\x00')
    cookie = struct.pack('!8sIIII64s', magic, pkg_len, toc_offset, toc_len, pyver, pylib)
    return host + bytes(archive) + cookie


def make_node_sea_elf(js_bytes):
    """Build a minimal ELF containing a NODE_SEA_BLOB ELF note payload."""
    name = b'NODE_SEA_BLOB\x00'
    name_padded = name.ljust((len(name) + 3) & ~3, b'\x00')
    desc_padded = js_bytes.ljust((len(js_bytes) + 3) & ~3, b'\x00')
    note = struct.pack('<III', len(name), len(js_bytes), 0) + name_padded + desc_padded
    return make_elf(bits=64, machine=0x3E, extra=b'\x00' * 16 + note)
