"""Tests for ghidra_machines.py (ELF, PE, Mach-O, COFF including signed negative & dotted values)."""
import os
import subprocess
import sys


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_ghidra_machines_parses_elf_pe_macho_coff(tmp_path):
    proc_lang = tmp_path / 'Ghidra' / 'Processors' / 'TestArch' / 'data' / 'languages'
    proc_lang.mkdir(parents=True)
    (proc_lang / 'test.opinion').write_text(
        """<opinions>
  <constraint loader="Executable and Linking Format (ELF)" compilerSpecID="default">
    <constraint primary="62" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="Portable Executable (PE)" compilerSpecID="windows">
    <constraint primary="34404" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="Mac OS X Mach-O" compilerSpecID="gcc">
    <constraint primary="16777223,16777228" processor="x86" endian="little" size="64"/>
    <constraint primary="12.0,12.9" processor="ARM" endian="little" size="32"/>
  </constraint>
  <constraint loader="MS Common Object File Format (COFF)" compilerSpecID="windows">
    <constraint primary="332,-31132,-21916" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="Common Object File Format (COFF)" compilerSpecID="default">
    <constraint primary="496" processor="x86" endian="little" size="32"/>
  </constraint>
</opinions>
"""
    )

    ext_lang = tmp_path / 'Ghidra' / 'Extensions' / 'PRU' / 'data' / 'languages'
    ext_lang.mkdir(parents=True)
    (ext_lang / 'pru.opinion').write_text(
        """<opinions>
  <constraint loader="Executable and Linking Format (ELF)" compilerSpecID="default">
    <constraint primary="144" processor="PRU" endian="little" size="32"/>
  </constraint>
</opinions>
"""
    )

    out = subprocess.check_output(
        [sys.executable, os.path.join(REPO, 'ghidra_machines.py'), str(tmp_path)],
        text=True,
    )
    found = set(out.strip().splitlines())
    assert 'elf 0x3e' in found
    assert 'elf 0x90' in found
    assert 'pe 0x8664' in found
    assert 'macho 0x1000007' in found
    assert 'macho 0x100000c' in found
    assert 'macho 0xc' in found
    assert 'coff 0x14c' in found
    assert 'coff 0x8664' in found  # -31132 & 0xFFFF
    assert 'coff 0xaa64' in found  # -21916 & 0xFFFF
    assert 'coff 0x1f0' in found
