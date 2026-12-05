"""End-to-end integration tests for decompile_many.sh across Tier 1 + Tier 2 formats."""
import os
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import (
    make_ar_archive,
    make_asar,
    make_coff_obj,
    make_dex,
    make_dotnet_singlefile,
    make_elf,
    make_fat_macho,
    make_java_class,
    make_lua,
    make_macho,
    make_pe,
    make_pyc,
    make_pyinstaller_bundle,
    make_wasm,
    make_zip,
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_fake_ghidra(ghidra_dir):
    """Create a fake Ghidra install with .opinion files and a fake support/analyzeHeadless."""
    lang = ghidra_dir / 'Ghidra' / 'Processors' / 'Fake' / 'data' / 'languages'
    lang.mkdir(parents=True)
    (lang / 'fake.opinion').write_text(
        """<opinions>
  <constraint loader="Executable and Linking Format (ELF)" compilerSpecID="default">
    <constraint primary="62" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="Portable Executable (PE)" compilerSpecID="windows">
    <constraint primary="332,34404" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="Mac OS X Mach-O" compilerSpecID="gcc">
    <constraint primary="16777223,16777228" processor="x86" endian="little" size="64"/>
  </constraint>
  <constraint loader="MS Common Object File Format (COFF)" compilerSpecID="windows">
    <constraint primary="-31132" processor="x86" endian="little" size="64"/>
  </constraint>
</opinions>
"""
    )
    support = ghidra_dir / 'support'
    support.mkdir(parents=True)
    ah = support / 'analyzeHeadless'
    ah.write_text('''#!/bin/bash
proj="$1"; pname="$2"; shift 2
infile=""; outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -import) infile="$2"; shift 2 ;;
    -postScript) outdir="$3"; shift 3 ;;
    *) shift ;;
  esac
done
mkdir -p "$proj/$pname.rep" "$outdir"
touch "$proj/$pname.gpr"
base="$(basename "$infile")"
echo "// fake C for $base" > "$outdir/$base.c"
printf "entry\\tname\\tbody_bytes\\tthunk\\tstatus\\n0\\tmain\\t16\\tfalse\\tok\\n" > "$outdir/$base.functions.tsv"
echo "DECOMPILE_SUMMARY	$base	ok=1	failed=0"
''')
    ah.chmod(ah.stat().st_mode | stat.S_IEXEC)


def make_tool(bin_dir, name, body):
    p = bin_dir / name
    p.write_text('#!/bin/bash\n' + body + '\n')
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def test_full_pipeline_tier1_and_tier2(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)

    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()

    # Fake tools for dotnet, jvm, wasm, lua — intentionally omit pycdc to test missing-tool retry!
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Managed {}" > "$outdir/Managed.cs"
''')
    make_tool(bin_dir, 'jadx', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class JvmOut {}" > "$outdir/JvmOut.java"
''')
    make_tool(bin_dir, 'wasm-decompile', '''
outfile=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outfile="$2"; shift 2 ;;
    *) shift ;;
  esac
done
echo "func f() {}" > "$outfile"
''')
    make_tool(bin_dir, 'unluac', 'echo "print(1)"')

    target = tmp_path / 'MyTarget'
    (target / 'sub').mkdir(parents=True)

    # Tier 1 binaries
    (target / 'native.exe').write_bytes(make_pe(machine=0x8664, pe64=True))
    (target / 'native.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'DIFF'))  # same stem as .exe!
    (target / 'app.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1))
    (target / 'mixed.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=0))
    (target / 'linux_bin').write_bytes(make_elf(bits=64, machine=0x3E))
    (target / 'unsupported_cpu').write_bytes(make_elf(bits=32, machine=0x90))  # not in fake ghidra!
    (target / 'sub' / 'mac_bin').write_bytes(make_macho(bits=64, cputype=0x01000007))
    s_x64 = make_macho(bits=64, cputype=0x01000007, payload=b'X64')
    s_arm = make_macho(bits=64, cputype=0x0100000C, payload=b'ARM')
    (target / 'universal').write_bytes(make_fat_macho([(0x01000007, 3, s_x64), (0x0100000C, 0, s_arm)]))
    (target / 'part.obj').write_bytes(make_coff_obj(machine=0x8664))
    (target / 'libutil.a').write_bytes(make_ar_archive([
        ('a.o', make_elf(bits=64, etype=1, machine=0x3E, extra=b'AAA')),
        ('b.o', make_elf(bits=64, etype=1, machine=0x3E, extra=b'BBB')),
    ]))
    make_zip(target / 'tool.jar', {'Main.class': make_java_class()})
    make_zip(target / 'mobile.apk', {'AndroidManifest.xml': b'1', 'classes.dex': make_dex()})

    # Tier 2 binaries
    (target / 'mod.wasm').write_bytes(make_wasm())
    (target / 'script.pyc').write_bytes(make_pyc())  # tool missing on run 1!
    (target / 'init.luac').write_bytes(make_lua())
    (target / 'app.asar').write_bytes(make_asar({'main.js': b'console.log("ok");'}))

    # Real bundles (DECOMPILE_BUNDLES=1 by default: unpack and decompile every embedded piece!)
    (target / 'sf_app.exe').write_bytes(make_dotnet_singlefile([
        ('Inner.dll', make_pe(machine=0x014C, pe64=False, clr_flags=1), 1),
        ('helper.dll', make_pe(machine=0x8664, pe64=True), 2),
    ], pe=True, major=6, compress=True))
    (target / 'pyapp').write_bytes(make_pyinstaller_bundle([
        ('main', b'\xe3' + b'\x00' * 24, b's', True),
        ('ext.so', make_elf(bits=64, machine=0x3E, extra=b'EXT'), b'b', True),
    ], pe=False, pyver=312))
    # False-positive marker on a regular PE -> falls back to Ghidra on itself!
    (target / 'false_pos.exe').write_bytes(make_pe(machine=0x8664, overlay=b'MEI\x0c\x0b\x0a\x0b\x0e' + b'not_a_carchive'))

    # Duplicate of linux_bin
    (target / 'sub' / 'linux_bin_copy').write_bytes(make_elf(bits=64, machine=0x3E))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }

    r1 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r1.returncode == 0, f'stdout:\n{r1.stdout}\nstderr:\n{r1.stderr}'

    dec = target / 'decompiled'
    # Check mirrored outputs
    assert (dec / 'ghidra' / 'native.exe.c').is_file()
    assert (dec / 'ghidra' / 'native.dll.c').is_file()
    # Distinct Ghidra logs for native.exe vs native.dll (no collision!)
    assert (dec / 'ghidra_logs' / 'native_exe.log').is_file()
    assert (dec / 'ghidra_logs' / 'native_dll.log').is_file()

    assert (dec / 'csharp' / 'app' / 'Managed.cs').is_file()
    assert (dec / 'csharp' / 'mixed' / 'Managed.cs').is_file()
    assert (dec / 'ghidra' / 'mixed.dll.c').is_file()
    assert (dec / 'ghidra' / 'linux_bin.c').is_file()
    assert (dec / 'ghidra' / 'sub' / 'mac_bin.c').is_file()
    assert (dec / 'ghidra' / 'universal' / 'universal.x86_64.c').is_file()
    assert (dec / 'ghidra' / 'universal' / 'universal.arm64.c').is_file()
    assert (dec / 'ghidra' / 'part.obj.c').is_file()
    assert (dec / 'ghidra' / 'libutil.a' / 'a.o.c').is_file()
    assert (dec / 'ghidra' / 'libutil.a' / 'b.o.c').is_file()
    assert (dec / 'java' / 'tool' / 'JvmOut.java').is_file()
    assert (dec / 'java' / 'mobile' / 'JvmOut.java').is_file()
    assert (dec / 'wasm' / 'mod.dcmp').is_file()
    assert (dec / 'lua' / 'init.lua').is_file()
    assert (dec / 'asar' / 'app' / 'main.js').read_bytes() == b'console.log("ok");'

    # Unpacked bundle pieces were decompiled by their respective backends!
    assert (dec / 'csharp' / 'sf_app.exe' / 'Inner' / 'Managed.cs').is_file()
    assert (dec / 'ghidra' / 'sf_app.exe' / 'helper.dll.c').is_file()
    assert (dec / 'ghidra' / 'pyapp' / 'ext.so.c').is_file()
    # False-positive bundle fell back cleanly to Ghidra
    assert (dec / 'ghidra' / 'false_pos.exe.c').is_file()

    # Check unsupported.tsv contains: unsupported_cpu, script.pyc, and pyapp:main.pyc (missing pycdc)
    unsup = (dec / 'unsupported.tsv').read_text()
    assert 'unsupported_cpu\t' in unsup
    assert 'script.pyc\t' in unsup
    assert 'pyapp:main.pyc\t' in unsup

    # Duplicate recorded
    assert 'sub/linux_bin_copy\t' in (dec / 'duplicates.tsv').read_text()

    # Check hash_index.tsv recorded completed bundles/containers, but NOT pyapp (missing pycdc), script.pyc, or unsupported_cpu
    idx_text = (dec / 'hash_index.tsv').read_text()
    assert '\tuniversal\tmacho_fat\n' in idx_text
    assert '\tlibutil.a\tarchive\n' in idx_text
    assert '\tapp.asar\tasar\n' in idx_text
    assert '\tsf_app.exe\tbundle\n' in idx_text
    assert '\tfalse_pos.exe\tbundle\n' in idx_text
    assert '\tpyapp\t' not in idx_text
    assert '\tscript.pyc\t' not in idx_text
    assert '\tunsupported_cpu\t' not in idx_text

    # Run 2: install pycdc -> retries script.pyc AND pyapp (completing pyapp/main.py)!
    make_tool(bin_dir, 'pycdc', 'echo "x = 1"')
    r2 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, f'stdout:\n{r2.stdout}\nstderr:\n{r2.stderr}'
    assert (dec / 'python' / 'script.py').read_text().strip() == 'x = 1'
    assert (dec / 'python' / 'pyapp' / 'main.py').read_text().strip() == 'x = 1'
    assert '\tpyapp\tbundle\n' in (dec / 'hash_index.tsv').read_text()
    # Previously completed binaries & bundles were skipped as duplicates on run 2
    dups2 = (dec / 'duplicates.tsv').read_text()
    assert 'universal\tmacho_fat\t' in dups2
    assert 'libutil.a\tarchive\t' in dups2
    assert 'app.asar\tasar\t' in dups2
    assert 'sf_app.exe\tbundle\t' in dups2


def test_decompile_bundles_zero_skips_bundles(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    target = tmp_path / 'SkipBundles'
    target.mkdir()
    (target / 'sf.exe').write_bytes(make_dotnet_singlefile([
        ('Inner.dll', make_pe(machine=0x014C, pe64=False, clr_flags=1), 1),
    ]))

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(tmp_path),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'DECOMPILE_BUNDLES': '0',
        'LC_ALL': 'C',
    }
    r = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert 'sf.exe\tbundle\t' in (target / 'decompiled' / 'unsupported.tsv').read_text()
    assert not (target / 'decompiled' / 'extracted' / 'sf.exe').exists()


def test_keep_ghidra_projects_zero_cleans_up_project_files(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    target = tmp_path / 'CleanTarget'
    target.mkdir()
    (target / 'a.elf').write_bytes(make_elf(bits=64, machine=0x3E))

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(tmp_path),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'KEEP_GHIDRA_PROJECTS': '0',
        'LC_ALL': 'C',
    }
    r = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert (target / 'decompiled' / 'ghidra' / 'a.elf.c').is_file()
    assert list((target / 'decompiled' / 'ghidra_projects').iterdir()) == []
