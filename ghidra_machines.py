#!/usr/bin/env python3
"""Print the ELF, PE, Mach-O, and COFF machine numbers a Ghidra install can load.

One "<fmt> <hex_machine>" per line (e.g. "elf 0x28", "pe 0x14c", "macho 0x1000007", "coff 0x8664").
Read from loader constraints in Ghidra/{Processors,Extensions}/*/data/languages/*.opinion.
Usage: ghidra_machines.py <ghidra-install-dir> [extra-dir ...]   (extra dirs are searched for *.opinion)
Prints nothing if none are found; the caller then skips nothing."""
import glob
import os
import sys
import xml.etree.ElementTree as ET

LOADERS = {
    'Executable and Linking Format (ELF)': 'elf',
    'Portable Executable (PE)': 'pe',
    'Mac OS X Mach-O': 'macho',
    'MS Common Object File Format (COFF)': 'coff',
    'Common Object File Format (COFF)': 'coff',
}


def parse_primary(fmt, token):
    """Parse a single comma-separated primary attribute value into an unsigned integer machine ID."""
    s = token.strip()
    if not s:
        return None
    # Mach-O opinions sometimes use "cputype.cpusubtype" (e.g. "12.9" for ARM)
    if fmt == 'macho' and '.' in s:
        s = s.split('.', 1)[0].strip()
    try:
        val = int(s, 0)
    except ValueError:
        return None
    # COFF opinions encode unsigned 16-bit machine IDs >= 0x8000 as signed shorts (e.g. -31132 == 0x8664)
    if val < 0:
        if fmt in ('coff', 'pe', 'elf'):
            val &= 0xFFFF
        else:
            val &= 0xFFFFFFFF
    return val


def collect_machines(ghidra_dir, extra_dirs=()):
    gbase = glob.escape(ghidra_dir)
    files = (
        glob.glob(os.path.join(gbase, 'Ghidra', 'Processors', '*', 'data', 'languages', '*.opinion'))
        + glob.glob(os.path.join(gbase, 'Ghidra', 'Extensions', '*', 'data', 'languages', '*.opinion'))
    )
    for d in extra_dirs:
        files += glob.glob(os.path.join(glob.escape(d), '**', '*.opinion'), recursive=True)

    found = set()
    for path in files:
        try:
            root = ET.parse(path).getroot()
        except (OSError, ET.ParseError) as e:
            print(f'ghidra_machines: {path}: {e}', file=sys.stderr)
            continue
        for top in root.iter('constraint'):
            fmt = LOADERS.get(top.get('loader'))
            if not fmt:
                continue
            for c in top.iter('constraint'):
                for v in (c.get('primary') or '').split(','):
                    val = parse_primary(fmt, v)
                    if val is not None:
                        found.add((fmt, val))
    return sorted(found)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return
    for fmt, m in collect_machines(argv[0], argv[1:]):
        print(fmt, hex(m))


if __name__ == '__main__':
    main()
