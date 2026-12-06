"""Tests for runner.py pre-analysis report, --dry-run, RAM warnings, live progress, summary, and queue mode."""
import os
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import (
    make_asar,
    make_elf,
    make_java_class,
    make_pe,
    make_pyc,
    make_wasm,
    make_zip,
)
from tests.test_pipeline import make_fake_ghidra, make_tool

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_ram_budget_warning():
    import runner

    warn = runner.check_ram_warning(jobs=5, maxmem_str='7G', host_ram_bytes=16 * 1024 ** 3)
    assert warn is not None
    assert '35.0 GB' in warn
    assert '16.0 GB' in warn

    ok = runner.check_ram_warning(jobs=2, maxmem_str='4G', host_ram_bytes=16 * 1024 ** 3)
    assert ok is None


def test_dry_run_prints_pre_analysis_and_writes_nothing(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    (ghidra / 'Ghidra' / 'application.properties').write_text('application.version=12.2\n')

    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    make_tool(bin_dir, 'ilspycmd', 'exit 0')

    target = tmp_path / 'DemoApp'
    target.mkdir()
    (target / 'big.elf').write_bytes(make_elf(bits=64, machine=0x3E, extra=b'\x00' * (256 * 1024)))
    (target / 'small.exe').write_bytes(make_pe(machine=0x8664, pe64=True))
    (target / 'managed.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1))
    (target / 'unsup.elf').write_bytes(make_elf(bits=32, machine=0x90))
    (target / 'script.pyc').write_bytes(make_pyc())
    (target / 'app.asar').write_bytes(make_asar({'index.js': b'1'}))
    (target / 'setup.exe').write_bytes(make_pe(machine=0x8664, overlay=b'MEI\x0c\x0b\x0a\x0b\x0e' + b'\x00' * 16))
    make_zip(target / 'lib.jar', {'A.class': make_java_class()})

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '3',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--dry-run', str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout + res.stderr

    # Must NOT write decompiled/ directory in --dry-run mode
    assert not (target / 'decompiled').exists()

    # Pre-analysis dashboard contents
    assert 'Pre-Analysis' in out
    assert '12.2' in out
    assert 'big.elf' in out  # largest Ghidra target called out
    assert 'Estimated time' in out
    assert 'dry run' in out.lower()
    # Calls out missing tools & unsupported items clearly
    assert 'pycdc' in out or 'pyc' in out
    assert '0x90' in out


def test_real_run_prints_progress_completions_and_actionable_summary(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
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

    target = tmp_path / 'Proj'
    target.mkdir()
    (target / 'svc.elf').write_bytes(make_elf(bits=64, machine=0x3E))
    (target / 'mod.wasm').write_bytes(make_wasm())
    (target / 'script.pyc').write_bytes(make_pyc())
    (target / 'unsup.elf').write_bytes(make_elf(bits=32, machine=0x90))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    combined = res.stdout + res.stderr

    assert 'Pre-Analysis' in combined
    assert 'svc.elf' in combined
    assert '1 fns' in combined or 'functions' in combined.lower()
    assert 'Summary' in combined
    # Actionable hints for skipped items
    assert 'pycdc' in combined
    assert '0x90' in combined


def test_two_phase_queue_mode_with_ghidra_queue_sh(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    target = tmp_path / 'QueuedApp'
    target.mkdir()
    (target / 'a.elf').write_bytes(make_elf(bits=64, machine=0x3E))
    (target / 'app.asar').write_bytes(make_asar({'a.js': b'ok'}))
    qfile = tmp_path / 'q.tsv'

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(tmp_path),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'GHIDRA_QUEUE_OUT': str(qfile),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    r1 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert r1.returncode == 0, r1.stderr
    assert qfile.is_file() and 'a.elf' in qfile.read_text()
    # Fast backend ran, Ghidra did NOT run yet
    assert (target / 'decompiled' / 'asar' / 'app' / 'a.js').is_file()
    assert not (target / 'decompiled' / 'ghidra' / 'a.elf.c').exists()

    # Now run ghidra_queue.sh on the saved queue
    env2 = dict(env)
    del env2['GHIDRA_QUEUE_OUT']
    r2 = subprocess.run(
        [os.path.join(REPO, 'ghidra_queue.sh'), str(qfile)],
        env=env2,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, r2.stderr
    assert (target / 'decompiled' / 'ghidra' / 'a.elf.c').is_file()
    assert '\ta.elf\telf\n' in (target / 'decompiled' / 'hash_index.tsv').read_text()
    assert 'Summary' in (r2.stdout + r2.stderr)


def test_dry_run_auto_install_tools_and_obfuscation_hints(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    tools_dir = tmp_path / 'tools_dir'
    make_tool(bin_dir, 'java', 'exit 0')

    target = tmp_path / 'HintApp'
    target.mkdir()
    make_zip(target / 'lib.jar', {'Main.class': make_java_class()})
    (target / 'mod.wasm').write_bytes(make_wasm())
    (target / 'Obf.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'ConfuserEx'))
    (target / 'packed.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'UPX0\x00UPX!'))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'TREE_DECOMPILER_TOOLS_DIR': str(tools_dir),
        'LC_ALL': 'C',
    }

    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--dry-run', '--auto-install-tools', str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout + res.stderr
    assert not (target / 'decompiled').exists()
    assert not tools_dir.exists()
    assert 'Auto-install plan' in out
    assert 'jadx' in out
    assert 'wabt' in out
    assert 'ConfuserEx' in out
    assert '--deobfuscate' in out
    assert 'UPX' in out


def test_upx_unpack_deobfuscate_and_auto_install_live(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    tools_dir = tmp_path / 'tools_dir'

    # Fake upx unpacks packed.dll into a clean PE copy
    make_tool(bin_dir, 'upx', '''
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) src="$1"; shift ;;
  esac
done
cp "$src" "$out"
echo "UNPACKED_BY_UPX" >> "$out"
''')

    # Fake de4dot cleans Obf.dll
    make_tool(bin_dir, 'de4dot', '''
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf "DEOBFUSCATED_OK" > "$out"
''')

    # Fake dotnet CLI installs a fake ilspycmd into --tool-path when --auto-install-tools runs!
    make_tool(bin_dir, 'dotnet', '''
tpath=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tool-path) tpath="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$tpath"
cat > "$tpath/ilspycmd" <<'EOF'
#!/bin/bash
outdir=""; target=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    -p|-il) shift ;;
    *) target="$1"; shift ;;
  esac
done
mkdir -p "$outdir"
if grep -q "DEOBFUSCATED_OK" "$target"; then
  echo "class CleanDeob {}" > "$outdir/Clean.cs"
else
  echo "class Raw {}" > "$outdir/Raw.cs"
fi
EOF
chmod +x "$tpath/ilspycmd"
''')

    target = tmp_path / 'LiveApp'
    target.mkdir()
    orig_packed = make_pe(machine=0x8664, pe64=True, overlay=b'UPX0\x00UPX!')
    (target / 'packed.dll').write_bytes(orig_packed)
    (target / 'Obf.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'ConfuserEx'))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'TREE_DECOMPILER_TOOLS_DIR': str(tools_dir),
        'DOTNET_MODE': 'csharp',
        'JOBS': '2',
        'LC_ALL': 'C',
    }

    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--auto-install-tools', '--deobfuscate', str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, f'stdout:\n{res.stdout}\nstderr:\n{res.stderr}'
    out = res.stdout + res.stderr

    # 1. ilspycmd was auto-installed into tools_dir/bin and used immediately
    assert (tools_dir / 'bin' / 'ilspycmd').is_file()
    # 2. Obf.dll was deobfuscated first and decompiled to CleanDeob
    assert 'Deobfuscation enabled' in out
    assert (target / 'decompiled' / 'deobfuscated' / 'Obf.dll').read_bytes() == b'DEOBFUSCATED_OK'
    assert 'class CleanDeob' in (target / 'decompiled' / 'csharp' / 'Obf' / 'Clean.cs').read_text()
    # 3. packed.dll was unpacked by upx into decompiled/unpacked/ before Ghidra (original untouched!)
    assert (target / 'decompiled' / 'unpacked' / 'packed.dll').is_file()
    assert b'UNPACKED_BY_UPX' in (target / 'decompiled' / 'unpacked' / 'packed.dll').read_bytes()
    assert (target / 'packed.dll').read_bytes() == orig_packed
    assert (target / 'decompiled' / 'ghidra' / 'packed.dll.c').is_file()


def test_max_ghidra_mb_skip_resource_dlls_and_hard_timeout(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Ok {}" > "$outdir/Ok.cs"
''')

    target = tmp_path / 'BigApp'
    (target / 'zh-Hant').mkdir(parents=True)
    # 2 MB native binary + tiny native binary + satellite .resources.dll + real managed .dll
    (target / 'huge.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'\x00' * (2 * 1024 * 1024)))
    (target / 'small.dll').write_bytes(make_pe(machine=0x8664, pe64=True))
    (target / 'zh-Hant' / 'App.resources.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1))
    (target / 'App.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'REAL'))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'MAX_GHIDRA_MB': '1',
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stderr

    dec = target / 'decompiled'
    # huge.dll (> 1 MB cap) skipped in unsupported.tsv; small.dll decompiled
    assert not (dec / 'ghidra' / 'huge.dll.c').exists()
    assert (dec / 'ghidra' / 'small.dll.c').is_file()
    assert 'huge.dll\t' in (dec / 'unsupported.tsv').read_text()
    assert 'MAX_GHIDRA_MB' in (dec / 'unsupported.tsv').read_text()

    # Satellite .resources.dll skipped by default in excluded.tsv; real App.dll decompiled
    assert 'zh-Hant/App.resources.dll\t' in (dec / 'excluded.tsv').read_text()
    assert not (dec / 'csharp' / 'zh-Hant' / 'App.resources').exists()
    assert (dec / 'csharp' / 'App' / 'Ok.cs').is_file()

    # Overriding --max-ghidra-mb 0 + SKIP_RESOURCE_DLLS=0 processes both on re-run!
    res2 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--max-ghidra-mb', '0', str(target)],
        env=dict(env, SKIP_RESOURCE_DLLS='0'), capture_output=True, text=True,
    )
    assert res2.returncode == 0, res2.stderr
    assert (dec / 'ghidra' / 'huge.dll.c').is_file()
    assert (dec / 'csharp' / 'zh-Hant' / 'App.resources' / 'Ok.cs').is_file()


def test_ghidra_one_enforces_hard_timeout(tmp_path):
    ghidra = tmp_path / 'hung_ghidra'
    support = ghidra / 'support'
    support.mkdir(parents=True)
    ah = support / 'analyzeHeadless'
    ah.write_text('#!/bin/bash\nsleep 30\n')
    ah.chmod(ah.stat().st_mode | stat.S_IEXEC)

    src = tmp_path / 'src'
    src.mkdir()
    (src / 'hang.elf').write_bytes(make_elf(bits=64, machine=0x3E))
    out = tmp_path / 'out'

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(tmp_path),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'GHIDRA_TIMEOUT': '1',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'ghidra_one.sh'), str(src), str(out), 'hang.elf'],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert res.returncode == 0  # ghidra_one.sh reports exit=124 in TSV line
    assert 'exit=124' in res.stdout


def test_exclude_txt_filters_unpacked_bundle_members_like_libpython(tmp_path):
    from tests.fixtures import make_pyinstaller_bundle

    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()

    target = tmp_path / 'PyApp'
    target.mkdir()
    bundle = make_pyinstaller_bundle(
        [
            ('libpython3.12.so.1.0', make_elf(bits=64, machine=0x3E, extra=b'CPYTHON'), b'b', True),
            ('custom_ext.so', make_elf(bits=64, machine=0x3E, extra=b'APP_EXT'), b'b', True),
        ],
        pe=False,
    )
    (target / 'mytool').write_bytes(bundle)

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, f'stdout:\n{res.stdout}\nstderr:\n{res.stderr}'

    dec = target / 'decompiled'
    # libpython unpacked from PyInstaller must be excluded, while custom_ext.so is decompiled
    assert not (dec / 'ghidra' / 'mytool' / 'libpython3.12.so.1.0.c').exists()
    assert (dec / 'ghidra' / 'mytool' / 'custom_ext.so.c').is_file()
    assert 'mytool/libpython3.12.so.1.0\telf' in (dec / 'excluded.tsv').read_text()


def test_system_libs_excluded_by_default_and_overridable(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Ok {}" > "$outdir/Ok.cs"
''')

    target = tmp_path / 'WinApp'
    (target / 'System').mkdir(parents=True)
    (target / 'System' / 'System.Threading.Thread.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'T1'))
    (target / 'System' / 'Microsoft.Win32.Primitives.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'T2'))
    (target / 'VCRUNTIME140.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'CRT'))
    (target / 'coreclr.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'CLR'))
    (target / 'MyApp.Core.dll').write_bytes(make_pe(machine=0x014C, pe64=False, clr_flags=1, overlay=b'APP'))

    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stderr

    dec = target / 'decompiled'
    excl = (dec / 'excluded.tsv').read_text()
    assert 'System/System.Threading.Thread.dll\tmanaged' in excl
    assert 'System/Microsoft.Win32.Primitives.dll\tmanaged' in excl
    assert 'VCRUNTIME140.dll\tnative' in excl
    assert 'coreclr.dll\tnative' in excl
    assert not (dec / 'ghidra' / 'VCRUNTIME140.dll.c').exists()
    assert not (dec / 'ghidra' / 'coreclr.dll.c').exists()
    assert (dec / 'csharp' / 'MyApp.Core' / 'Ok.cs').is_file()

    # --no-excludes includes them on re-run without editing exclude.txt
    res2 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--no-excludes', str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res2.returncode == 0, res2.stderr
    assert (dec / 'csharp' / 'System' / 'System.Threading.Thread' / 'Ok.cs').is_file()
    assert (dec / 'ghidra' / 'VCRUNTIME140.dll.c').is_file()

    # --exclude-file adds custom globs cleanly
    custom_excl = tmp_path / 'custom_exclude.txt'
    custom_excl.write_text('*/CustomSkip.dll\n')
    (target / 'CustomSkip.dll').write_bytes(make_pe(machine=0x8664, pe64=True, overlay=b'SKIPME'))
    res3 = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), '--exclude-file', str(custom_excl), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res3.returncode == 0, res3.stderr
    assert not (dec / 'ghidra' / 'CustomSkip.dll.c').exists()
    assert 'CustomSkip.dll\tnative' in (dec / 'excluded.tsv').read_text()


def test_wine_os_system_dirs_excluded_while_wine_app_dirs_preserved(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()

    target = tmp_path / 'WineDrop'
    (target / 'bottle' / 'drive_c' / 'windows' / 'system32').mkdir(parents=True)
    (target / 'bottle' / 'drive_c' / 'users' / 'alice' / 'AppData' / 'Local' / 'App').mkdir(parents=True)
    (target / 'usr' / 'lib' / 'wine' / 'x86_64-windows').mkdir(parents=True)

    (target / 'bottle' / 'drive_c' / 'windows' / 'system32' / 'shell32.dll').write_bytes(make_pe(machine=0x8664, overlay=b'WINE_SYS'))
    (target / 'usr' / 'lib' / 'wine' / 'x86_64-windows' / 'shell32.dll').write_bytes(make_pe(machine=0x8664, overlay=b'WINE_LIB'))
    (target / 'bottle' / 'drive_c' / 'users' / 'alice' / 'AppData' / 'Local' / 'App' / 'target.exe').write_bytes(make_pe(machine=0x8664, overlay=b'USER_APP'))

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stderr

    dec = target / 'decompiled'
    excl = (dec / 'excluded.tsv').read_text()
    assert 'bottle/drive_c/windows/system32/shell32.dll\tnative' in excl
    assert 'usr/lib/wine/x86_64-windows/shell32.dll\tnative' in excl
    assert not (dec / 'ghidra' / 'bottle' / 'drive_c' / 'windows' / 'system32' / 'shell32.dll.c').exists()
    assert not (dec / 'ghidra' / 'usr' / 'lib' / 'wine' / 'x86_64-windows' / 'shell32.dll.c').exists()
    # App binaries inside the Wine bottle MUST still be decompiled!
    assert (dec / 'ghidra' / 'bottle' / 'drive_c' / 'users' / 'alice' / 'AppData' / 'Local' / 'App' / 'target.exe.c').is_file()


def test_v8_ffmpeg_excluded_and_partial_timeout_logged(tmp_path):
    ghidra = tmp_path / 'fake_ghidra'
    make_fake_ghidra(ghidra)
    # Override fake analyzeHeadless to emit truncated=true in DECOMPILE_SUMMARY and record timeout args
    ah = ghidra / 'support' / 'analyzeHeadless'
    args_log = tmp_path / 'ah_args.txt'
    ah.write_text(f'''#!/bin/bash
printf '%s\\n' "$@" > "{args_log}"
inp=""; outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -import) inp="$2"; shift 2 ;;
    -postScript) outdir="$3"; shift 3 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
base="$(basename "$inp")"
echo "// partial C" > "$outdir/$base.c"
echo -e "DECOMPILE_SUMMARY\\t$base\\tok=42\\tfailed=1\\ttruncated=true"
''')
    ah.chmod(ah.stat().st_mode | stat.S_IEXEC)

    fake_home = tmp_path / 'fake_home'
    fake_home.mkdir()
    target = tmp_path / 'MediaApp'
    target.mkdir()
    (target / 'v8.dll').write_bytes(make_pe(machine=0x8664, overlay=b'V8'))
    (target / 'avcodec-60.dll').write_bytes(make_pe(machine=0x8664, overlay=b'FFMPEG'))
    (target / 'app.exe').write_bytes(make_pe(machine=0x8664, overlay=b'APP'))

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(fake_home),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'JOBS': '2',
        'LC_ALL': 'C',
    }
    res = subprocess.run(
        [os.path.join(REPO, 'decompile_many.sh'), str(target)],
        env=env, capture_output=True, text=True,
    )
    assert res.returncode == 0, res.stderr
    out = res.stdout + res.stderr

    # Default GHIDRA_TIMEOUT is 5400s (90m) with 1500s analysis + 3300s decompile headroom
    assert 'GHIDRA_TIMEOUT=5400s' in out
    ah_args = args_log.read_text().splitlines()
    assert '1500' in ah_args
    assert '3300' in ah_args

    # v8.dll and avcodec-60.dll excluded; app.exe decompiled with partial/timeout note
    dec = target / 'decompiled'
    excl = (dec / 'excluded.tsv').read_text()
    assert 'v8.dll\tnative' in excl
    assert 'avcodec-60.dll\tnative' in excl
    assert not (dec / 'ghidra' / 'v8.dll.c').exists()
    assert (dec / 'ghidra' / 'app.exe.c').is_file()
    assert 'partial/timeout' in out


def test_ghidra_one_closes_stdin_and_dockerfile_uses_jdk(tmp_path):
    # A fake analyzeHeadless prompting on stdin (like Ghidra's JDK prompt) must NOT hang!
    ghidra = tmp_path / 'prompt_ghidra'
    support = ghidra / 'support'
    support.mkdir(parents=True)
    ah = support / 'analyzeHeadless'
    ah.write_text('#!/bin/bash\nprintf "Enter path to JDK home directory: "\nread -r ans || exit 1\nexit 0\n')
    ah.chmod(ah.stat().st_mode | stat.S_IEXEC)

    src = tmp_path / 'src'
    src.mkdir()
    (src / 'a.elf').write_bytes(make_elf(bits=64, machine=0x3E))
    out = tmp_path / 'out'

    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': str(tmp_path),
        'GHIDRA_INSTALL_DIR': str(ghidra),
        'GHIDRA_TIMEOUT': '30',
        'LC_ALL': 'C',
    }
    # Pass an open pipe on stdin (write end held open) so ghidra_one.sh itself must redirect < /dev/null
    r_fd, w_fd = os.pipe()
    proc = subprocess.Popen(
        [os.path.join(REPO, 'ghidra_one.sh'), str(src), str(out), 'a.elf'],
        env=env, stdin=r_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    os.close(r_fd)
    try:
        stdout, stderr = proc.communicate(timeout=3)
    finally:
        os.close(w_fd)
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0, stderr
    assert 'exit=1' in stdout

    # Dockerfile must install a full JDK (javac required by Ghidra), not a JRE
    with open(os.path.join(REPO, 'Dockerfile'), 'r', encoding='utf-8') as fh:
        dockerfile = fh.read()
    assert 'eclipse-temurin:25-jdk' in dockerfile
    assert 'eclipse-temurin:25-jre' not in dockerfile
