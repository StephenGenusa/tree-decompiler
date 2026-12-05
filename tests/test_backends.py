"""Tests for modular decompiler backends (backends/*.sh) using isolated fake tools on PATH."""
import os
import stat
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests.fixtures import make_dex, make_lua, make_pe, make_pyc, make_wasm, make_zip

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_tool(bin_dir, name, body):
    p = bin_dir / name
    p.write_text('#!/bin/bash\n' + body + '\n')
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def base_env(bin_dir, extra=None):
    # Minimal PATH containing fake bin_dir + standard coreutils (/usr/bin, /bin)
    # Use a temp HOME so ~/.dotnet/tools/ilspycmd doesn't leak into missing-tool tests
    env = {
        'PATH': f'{bin_dir}:/usr/bin:/bin',
        'HOME': str(bin_dir.parent / 'fake_home'),
        'LC_ALL': 'C',
    }
    if extra:
        env.update(extra)
    return env


def test_dotnet_backend_auto_prefers_csharp_then_falls_back_to_il(tmp_path):
    src = tmp_path / 'src'
    out = tmp_path / 'out'
    bin_dir = tmp_path / 'bin'
    (tmp_path / 'fake_home').mkdir()
    src.mkdir()
    bin_dir.mkdir()
    (src / 'App.dll').write_bytes(make_pe(clr_flags=1))

    # 1. With ilspycmd present, DOTNET_MODE=auto outputs C# project under out/csharp/App/
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Program {}" > "$outdir/Program.cs"
''')
    res = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out), 'App.dll'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert (out / 'csharp' / 'App' / 'Program.cs').is_file()

    # 2. Without ilspycmd, DOTNET_MODE=auto falls back to ikdasm -> out/il/App.il
    (bin_dir / 'ilspycmd').unlink()
    out2 = tmp_path / 'out2'
    make_tool(bin_dir, 'ikdasm', 'echo "// IL output"')
    res2 = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out2), 'App.dll'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert res2.returncode == 0, res2.stderr
    assert (out2 / 'il' / 'App.il').read_text().strip() == '// IL output'

    # 3. With DOTNET_MODE=both, generates both C# and IL
    make_tool(bin_dir, 'ilspycmd', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Both {}" > "$outdir/Both.cs"
''')
    out3 = tmp_path / 'out3'
    res3 = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out3), 'App.dll'],
        env=base_env(bin_dir, {'DOTNET_MODE': 'both'}),
        capture_output=True,
        text=True,
    )
    assert res3.returncode == 0, res3.stderr
    assert (out3 / 'csharp' / 'App' / 'Both.cs').is_file()
    assert (out3 / 'il' / 'App.il').is_file()

    # 4. Stem collision (App.dll + App.exe) produces distinct dirs in csharp/
    (src / 'App.exe').write_bytes(make_pe(clr_flags=1))
    res4 = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(out3), 'App.exe'],
        env=base_env(bin_dir, {'DOTNET_MODE': 'csharp'}),
        capture_output=True,
        text=True,
    )
    assert res4.returncode == 0, res4.stderr
    assert (out3 / 'csharp' / 'App.exe' / 'Both.cs').is_file()

    # 5. Missing tools in csharp-only mode returns 127
    (bin_dir / 'ilspycmd').unlink()
    res5 = subprocess.run(
        [os.path.join(REPO, 'backends', 'dotnet.sh'), str(src), str(tmp_path / 'out5'), 'App.dll'],
        env=base_env(bin_dir, {'DOTNET_MODE': 'csharp'}),
        capture_output=True,
        text=True,
    )
    assert res5.returncode == 127


def test_jvm_backend_jadx_cfr_and_missing(tmp_path):
    src = tmp_path / 'src'
    out = tmp_path / 'out'
    bin_dir = tmp_path / 'bin'
    (tmp_path / 'fake_home').mkdir()
    src.mkdir()
    bin_dir.mkdir()
    make_zip(src / 'lib.jar', {'Main.class': b'\xca\xfe\xba\xbe'})
    (src / 'app.dex').write_bytes(make_dex())

    # Missing all tools -> exit 127
    r_miss = subprocess.run(
        [os.path.join(REPO, 'backends', 'jvm.sh'), str(src), str(out), 'lib.jar', 'jvm'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert r_miss.returncode == 127

    # Fallback to cfr for jvm
    make_tool(bin_dir, 'cfr', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --outputdir) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir"
echo "class Main {}" > "$outdir/Main.java"
''')
    r_cfr = subprocess.run(
        [os.path.join(REPO, 'backends', 'jvm.sh'), str(src), str(out), 'lib.jar', 'jvm'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert r_cfr.returncode == 0, r_cfr.stderr
    assert (out / 'java' / 'lib' / 'Main.java').is_file()

    # Android requires jadx -> still 127 with only cfr
    r_and_miss = subprocess.run(
        [os.path.join(REPO, 'backends', 'jvm.sh'), str(src), str(out), 'app.dex', 'android'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert r_and_miss.returncode == 127

    # With jadx present -> succeeds for android
    make_tool(bin_dir, 'jadx', '''
outdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) outdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$outdir/sources"
echo "class Activity {}" > "$outdir/sources/Activity.java"
''')
    r_jadx = subprocess.run(
        [os.path.join(REPO, 'backends', 'jvm.sh'), str(src), str(out), 'app.dex', 'android'],
        env=base_env(bin_dir),
        capture_output=True,
        text=True,
    )
    assert r_jadx.returncode == 0, r_jadx.stderr
    assert (out / 'java' / 'app' / 'sources' / 'Activity.java').is_file()


def test_wasm_pyc_lua_backends(tmp_path):
    src = tmp_path / 'src'
    out = tmp_path / 'out'
    bin_dir = tmp_path / 'bin'
    (tmp_path / 'fake_home').mkdir()
    src.mkdir()
    bin_dir.mkdir()
    (src / 'm.wasm').write_bytes(make_wasm())
    (src / 's.pyc').write_bytes(make_pyc())
    (src / 'c.luac').write_bytes(make_lua())

    # All 3 return 127 when tools are missing
    for script, fname in [('wasm.sh', 'm.wasm'), ('pyc.sh', 's.pyc'), ('lua.sh', 'c.luac')]:
        r = subprocess.run(
            [os.path.join(REPO, 'backends', script), str(src), str(out), fname],
            env=base_env(bin_dir),
            capture_output=True,
            text=True,
        )
        assert r.returncode == 127, f'{script} should exit 127 when missing tools'

    # Install fake tools and verify mirrored outputs
    make_tool(bin_dir, 'wasm-decompile', '''
outfile=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) outfile="$2"; shift 2 ;;
    *) shift ;;
  esac
done
echo "function main() {}" > "$outfile"
''')
    make_tool(bin_dir, 'pycdc', 'echo "def hello(): return 42"')
    make_tool(bin_dir, 'unluac', 'echo "return function() end"')

    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'wasm.sh'), str(src), str(out), 'm.wasm'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out / 'wasm' / 'm.dcmp').read_text().strip() == 'function main() {}'

    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'pyc.sh'), str(src), str(out), 's.pyc'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out / 'python' / 's.py').read_text().strip() == 'def hello(): return 42'

    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'lua.sh'), str(src), str(out), 'c.luac'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out / 'lua' / 'c.lua').read_text().strip() == 'return function() end'


def test_pyc_backend_routes_by_python_version(tmp_path):
    src = tmp_path / 'src'
    bin_dir = tmp_path / 'bin'
    (tmp_path / 'fake_home').mkdir()
    src.mkdir()
    bin_dir.mkdir()
    (src / 'a.pyc').write_bytes(make_pyc())

    make_tool(bin_dir, 'pycdc', 'echo "def ok(): return 1"')
    make_tool(bin_dir, 'uncompyle6', 'echo "# by uncompyle6"')
    make_tool(bin_dir, 'decompyle3', 'echo "# by decompyle3"')

    # 1. Clean pycdc output is preferred for all versions (3.8 and 3.12 alike)
    out38_clean = tmp_path / 'out38_clean'
    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'pyc.sh'), str(src), str(out38_clean), 'a.pyc', 'PYC-3.8'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out38_clean / 'python' / 'a.py').read_text().strip() == 'def ok(): return 1'

    out312 = tmp_path / 'out312'
    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'pyc.sh'), str(src), str(out312), 'a.pyc', 'PYC-3.12'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out312 / 'python' / 'a.py').read_text().strip() == 'def ok(): return 1'

    # 2. If pycdc reports Decompyle incomplete on Python <= 3.8, rescue with uncompyle6!
    make_tool(bin_dir, 'pycdc', 'printf "# WARNING: Decompyle incomplete\\ndef partial(): pass\\n"')
    out38_rescue = tmp_path / 'out38_rescue'
    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'pyc.sh'), str(src), str(out38_rescue), 'a.pyc', 'PYC-3.8'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert (out38_rescue / 'python' / 'a.py').read_text().strip() == '# by uncompyle6'

    # 3. If uncompyle6 & decompyle3 also fail during rescue, preserve pycdc's partial output
    make_tool(bin_dir, 'uncompyle6', 'exit 1')
    make_tool(bin_dir, 'decompyle3', 'exit 1')
    out38_keep = tmp_path / 'out38_keep'
    assert subprocess.run(
        [os.path.join(REPO, 'backends', 'pyc.sh'), str(src), str(out38_keep), 'a.pyc', 'PYC-3.8'],
        env=base_env(bin_dir),
    ).returncode == 0
    assert 'def partial()' in (out38_keep / 'python' / 'a.py').read_text()
