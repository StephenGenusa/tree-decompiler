"""Tests for on-demand user-space tool installer (tool_installer.py)."""
import hashlib
import io
import os
import stat
import subprocess
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tool_installer  # noqa: E402


def sha256_of(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_plan_missing_tools_is_lazy_and_deduplicated(monkeypatch, tmp_path):
    # Fake PATH with java present, no dotnet/jadx/wabt/7z
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    j = fake_bin / 'java'
    j.write_text('#!/bin/bash\nexit 0\n')
    j.chmod(j.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv('PATH', str(fake_bin))

    tools_state = {
        'dotnet': (False, 'missing'),
        'jvm': (False, 'missing'),
        'android': (False, 'missing'),
        'wasm': (False, 'missing'),
        'pyc': (False, 'missing'),
        'lua': (False, 'missing'),
        '_7z': (False, 'missing'),
        '_inno': (False, 'missing'),
    }

    # Only jvm, android, wasm, nsis are needed -> should NOT plan pyc, lua, dotnet, or inno!
    plan = tool_installer.plan_missing_tools({'jvm', 'android', 'wasm', 'nsis'}, tools_state)
    by_tool = {p['tool']: p for p in plan}
    assert set(by_tool.keys()) == {'jadx', 'wabt', '7z'}
    # jvm + android deduplicated into single jadx install
    assert sorted(by_tool['jadx']['kinds']) == ['android', 'jvm']
    assert by_tool['jadx']['mode'] == 'auto'
    assert by_tool['wabt']['mode'] == 'auto'
    # System package 7z is NEVER auto-sudoed
    assert by_tool['7z']['mode'] == 'manual'
    assert '7z' in by_tool['7z']['manual_hint'] or 'p7zip' in by_tool['7z']['manual_hint']


def test_download_and_verify_sha256_pass_and_reject_mismatch(tmp_path):
    src = tmp_path / 'artifact.bin'
    src.write_bytes(b'trusted release payload')
    good_hash = sha256_of(src)
    url = src.as_uri()

    dest_ok = tmp_path / 'ok.bin'
    tool_installer.download_and_verify(url, str(dest_ok), expected_sha256=f'sha256:{good_hash}')
    assert dest_ok.read_bytes() == b'trusted release payload'

    dest_bad = tmp_path / 'bad.bin'
    with pytest.raises(ValueError, match='SHA-256'):
        tool_installer.download_and_verify(url, str(dest_bad), expected_sha256='0' * 64)
    # Corrupted/tampered download must be removed
    assert not dest_bad.exists()


def test_install_jadx_from_verified_zip(tmp_path):
    zip_path = tmp_path / 'jadx-1.5.0.zip'
    with zipfile.ZipFile(zip_path, 'w') as zf:
        zf.writestr('bin/jadx', '#!/bin/bash\necho "jadx-ok $@"\n')
        zf.writestr('lib/jadx.jar', b'PK')
        zf.writestr('../../evil.sh', 'pwned')  # traversal entry must be rejected/skipped

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_jadx(
        str(tools_dir),
        download_url=zip_path.as_uri(),
        expected_sha256=sha256_of(zip_path),
    )
    assert ok, msg
    shim = tools_dir / 'bin' / 'jadx'
    assert shim.exists() and os.access(shim, os.X_OK)
    out = subprocess.check_output([str(shim), '--version'], text=True)
    assert 'jadx-ok --version' in out
    assert not (tmp_path / 'evil.sh').exists()


def test_install_wabt_from_verified_tarball(tmp_path):
    tar_path = tmp_path / 'wabt-1.0.42-linux-x64.tar.gz'
    with tarfile.open(tar_path, 'w:gz') as tf:
        for name in ('wasm-decompile', 'wasm2c', 'wasm-objdump'):
            content = f'#!/bin/bash\necho "{name}-ok"\n'.encode('utf-8')
            ti = tarfile.TarInfo(f'wabt-1.0.42/bin/{name}')
            ti.size = len(content)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(content))

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_wabt(
        str(tools_dir),
        download_url=tar_path.as_uri(),
        expected_sha256=sha256_of(tar_path),
    )
    assert ok, msg
    for name in ('wasm-decompile', 'wasm2c', 'wasm-objdump'):
        shim = tools_dir / 'bin' / name
        assert shim.exists() and os.access(shim, os.X_OK)
        assert subprocess.check_output([str(shim)], text=True).strip() == f'{name}-ok'


def test_install_unluac_jar_creates_wrapper(tmp_path, monkeypatch):
    jar_path = tmp_path / 'unluac.jar'
    jar_path.write_bytes(b'PK\x03\x04fakejar')

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_unluac(
        str(tools_dir),
        download_url=jar_path.as_uri(),
        expected_sha256=sha256_of(jar_path),
    )
    assert ok, msg
    shim = tools_dir / 'bin' / 'unluac'
    assert shim.exists() and os.access(shim, os.X_OK)
    assert 'unluac.jar' in shim.read_text()
    assert (tools_dir / 'opt' / 'unluac' / 'unluac.jar').read_bytes() == b'PK\x03\x04fakejar'


def test_install_ilspycmd_uses_user_tool_path(tmp_path, monkeypatch):
    fake_bin = tmp_path / 'fake_bin'
    fake_bin.mkdir()
    dn = fake_bin / 'dotnet'
    dn.write_text('''#!/bin/bash
tpath=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tool-path) tpath="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$tpath"
printf "#!/bin/bash\\necho ilspy-ok\\n" > "$tpath/ilspycmd"
chmod +x "$tpath/ilspycmd"
''')
    dn.chmod(dn.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv('PATH', f'{fake_bin}:/usr/bin:/bin')

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_ilspycmd(str(tools_dir))
    assert ok, msg
    assert (tools_dir / 'bin' / 'ilspycmd').is_file()


def test_download_refuses_missing_sha256_and_all_pins_have_64hex_hashes(tmp_path):
    src = tmp_path / 'a.bin'
    src.write_bytes(b'abc')
    with pytest.raises(ValueError, match='SHA-256'):
        tool_installer.download_and_verify(src.as_uri(), str(tmp_path / 'out.bin'), expected_sha256='')

    # Verify every hardcoded archive pin has a real 64-char hex SHA-256
    for name in ('jadx', 'unluac'):
        h = tool_installer.PINNED_RELEASES[name]['sha256']
        assert len(h) == 64 and all(c in '0123456789abcdef' for c in h)
    for name in ('wabt', 'upx'):
        for plat, (url, h) in tool_installer.PINNED_RELEASES[name]['platforms'].items():
            assert url.startswith('https://')
            assert len(h) == 64 and all(c in '0123456789abcdef' for c in h)
    assert tool_installer.PINNED_RELEASES['ilspycmd']['version']
    assert all('==' in p for p in tool_installer.PINNED_RELEASES['pyc']['packages'])


def test_install_upx_from_verified_tar_xz(tmp_path):
    tar_path = tmp_path / 'upx-5.3.1-amd64_linux.tar.xz'
    with tarfile.open(tar_path, 'w:xz') as tf:
        content = b'#!/bin/bash\necho "upx-5.3.1-ok"\n'
        ti = tarfile.TarInfo('upx-5.3.1-amd64_linux/upx')
        ti.size = len(content)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(content))

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_upx(
        str(tools_dir),
        download_url=tar_path.as_uri(),
        expected_sha256=sha256_of(tar_path),
    )
    assert ok, msg
    shim = tools_dir / 'bin' / 'upx'
    assert shim.exists() and os.access(shim, os.X_OK)
    assert subprocess.check_output([str(shim)], text=True).strip() == 'upx-5.3.1-ok'


def test_pinned_de4dotex_and_netreactorslayer_installers(tmp_path):
    # Verify hardcoded 64-hex SHA-256 digests exist for de4dotEx and netreactorslayer
    for name in ('de4dotEx', 'netreactorslayer'):
        assert name in tool_installer.PINNED_RELEASES
        for plat, (url, h) in tool_installer.PINNED_RELEASES[name]['platforms'].items():
            assert url.startswith('https://')
            assert len(h) == 64 and all(c in '0123456789abcdef' for c in h)

    # Test install_de4dotex from mocked zip
    z_de4 = tmp_path / 'de4dotEx-3.12.0-net10.0-linux-x64.zip'
    with zipfile.ZipFile(z_de4, 'w') as zf:
        zf.writestr('de4dot', '#!/bin/bash\necho "de4dotEx-ok"\n')
    tools_dir = tmp_path / 'tools'
    ok1, msg1 = tool_installer.install_de4dotex(
        str(tools_dir), download_url=z_de4.as_uri(), expected_sha256=sha256_of(z_de4)
    )
    assert ok1, msg1
    assert (tools_dir / 'bin' / 'de4dotEx').exists()
    assert subprocess.check_output([str(tools_dir / 'bin' / 'de4dotEx')], text=True).strip() == 'de4dotEx-ok'

    # Test install_netreactorslayer from mocked zip
    z_nrs = tmp_path / 'NETReactorSlayer.CLI-net6.0-linux64.zip'
    with zipfile.ZipFile(z_nrs, 'w') as zf:
        zf.writestr('NETReactorSlayer.CLI', '#!/bin/bash\necho "nrs-ok"\n')
    ok2, msg2 = tool_installer.install_netreactorslayer(
        str(tools_dir), download_url=z_nrs.as_uri(), expected_sha256=sha256_of(z_nrs)
    )
    assert ok2, msg2
    assert (tools_dir / 'bin' / 'NETReactorSlayer.CLI').exists()
    assert subprocess.check_output([str(tools_dir / 'bin' / 'NETReactorSlayer.CLI')], text=True).strip() == 'nrs-ok'


def test_install_pycdc_from_verified_tarball_and_cpp_detection(tmp_path, monkeypatch):
    assert 'pycdc' in tool_installer.PINNED_RELEASES
    h = tool_installer.PINNED_RELEASES['pycdc']['sha256']
    assert len(h) == 64 and all(c in '0123456789abcdef' for c in h)

    # Create fake cmake + g++ on PATH
    fake_bin = tmp_path / 'fake_bin'
    fake_bin.mkdir()
    for name in ('g++',):
        p = fake_bin / name
        p.write_text('#!/bin/bash\nexit 0\n')
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    cmake = fake_bin / 'cmake'
    cmake.write_text('''#!/bin/bash
bdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    -B|--build) bdir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$bdir"
printf "#!/bin/bash\\necho pycdc-built-ok\\n" > "$bdir/pycdc"
chmod +x "$bdir/pycdc"
''')
    cmake.chmod(cmake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv('PATH', f'{fake_bin}:/usr/bin:/bin')
    assert tool_installer.has_cpp_toolchain()

    tar_path = tmp_path / 'pycdc.tar.gz'
    with tarfile.open(tar_path, 'w:gz') as tf:
        data = b'cmake_minimum_required(VERSION 3.12)\n'
        ti = tarfile.TarInfo('pycdc-abc123/CMakeLists.txt')
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    tools_dir = tmp_path / 'tools'
    ok, msg = tool_installer.install_pycdc(
        str(tools_dir), download_url=tar_path.as_uri(), expected_sha256=sha256_of(tar_path)
    )
    assert ok, msg
    shim = tools_dir / 'bin' / 'pycdc'
    assert shim.exists() and os.access(shim, os.X_OK)
    assert subprocess.check_output([str(shim)], text=True).strip() == 'pycdc-built-ok'
