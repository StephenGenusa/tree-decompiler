#!/usr/bin/env python3
"""On-demand user-space installer for optional tree-decompiler backends.

Default behavior in runner.py is AUTO_INSTALL_TOOLS=0 (disabled).
When explicitly opted into (--auto-install-tools / AUTO_INSTALL_TOOLS=1), installs ONLY
the missing tools needed for binary formats actually found in the target directory into
a self-contained user directory (~/.local/share/tree-decompiler by default, override via
TREE_DECOMPILER_TOOLS_DIR). Never invokes sudo; system packages print manual hints.
"""
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

USER_AGENT = 'tree-decompiler-installer/1.0'
UNLUAC_DEFAULT_URL = 'https://sourceforge.net/projects/unluac/files/Unstable/unluac_2023_12_24.jar/download'


def get_tools_dir():
    return os.path.expanduser(
        os.environ.get('TREE_DECOMPILER_TOOLS_DIR', '~/.local/share/tree-decompiler')
    )


def get_bin_dir(tools_dir=None):
    return os.path.join(tools_dir or get_tools_dir(), 'bin')


def _pkg_hint(deb_pkg, brew_pkg):
    if sys.platform == 'darwin':
        return f'brew install {brew_pkg}'
    if shutil.which('apt-get') or shutil.which('apt'):
        return f'sudo apt install {deb_pkg}'
    if shutil.which('dnf'):
        return f'sudo dnf install {deb_pkg}'
    return f'install {deb_pkg} using your system package manager'


def _wabt_asset_tag():
    mach = platform.machine().lower()
    if sys.platform.startswith('linux'):
        if mach in ('x86_64', 'amd64'):
            return 'linux-x64'
        if mach in ('aarch64', 'arm64'):
            return 'linux-arm64'
    elif sys.platform == 'darwin':
        if mach in ('arm64', 'aarch64'):
            return 'macos-arm64'
        if mach in ('x86_64', 'amd64'):
            return 'macos-x64'
    return None


def plan_missing_tools(needed_kinds, tools_state):
    """Build a deduplicated, on-demand install plan for missing tools actually needed."""
    has_java = bool(shutil.which('java'))
    has_dotnet = bool(shutil.which('dotnet'))
    wabt_tag = _wabt_asset_tag()

    by_tool = {}

    def add(tool, kind, mode, summary, manual_hint):
        if tool in by_tool:
            if kind not in by_tool[tool]['kinds']:
                by_tool[tool]['kinds'].append(kind)
            return
        by_tool[tool] = {
            'tool': tool,
            'kinds': [kind],
            'mode': mode,
            'summary': summary,
            'manual_hint': manual_hint,
        }

    for kind in sorted(needed_kinds):
        if kind in ('jvm', 'android'):
            if not tools_state.get(kind, (False, ''))[0]:
                if has_java:
                    add('jadx', kind, 'auto', 'download official skylot/jadx release zip (Java)', 'Install jadx from https://github.com/skylot/jadx/releases')
                else:
                    add('jadx', kind, 'manual', 'requires Java runtime first', 'Install JDK 11+ and jadx (https://github.com/skylot/jadx/releases)')
        elif kind == 'wasm':
            if not tools_state.get('wasm', (False, ''))[0]:
                if wabt_tag:
                    add('wabt', kind, 'auto', f'download official WebAssembly/wabt ({wabt_tag}) tarball', _pkg_hint('wabt', 'wabt'))
                else:
                    add('wabt', kind, 'manual', 'no prebuilt wabt binary for this platform', _pkg_hint('wabt', 'wabt'))
        elif kind == 'lua':
            if not tools_state.get('lua', (False, ''))[0]:
                if has_java:
                    add('unluac', kind, 'auto', 'download unluac.jar + create user-space wrapper', 'Download unluac.jar (https://sourceforge.net/projects/unluac/) or install luadec')
                else:
                    add('unluac', kind, 'manual', 'requires Java runtime first', 'Install Java + unluac.jar or luadec')
        elif kind == 'dotnet':
            if not tools_state.get('dotnet', (False, ''))[0]:
                if has_dotnet:
                    add('ilspycmd', kind, 'auto', 'install ilspycmd into user tools dir via dotnet CLI', 'dotnet tool install -g ilspycmd')
                else:
                    add('ilspycmd', kind, 'manual', '.NET SDK not found on PATH', 'Install .NET SDK and run `dotnet tool install -g ilspycmd`, or ' + _pkg_hint('mono-devel', 'mono'))
        elif kind == 'pyc':
            if not tools_state.get('pyc', (False, ''))[0]:
                add('pyc', kind, 'auto', 'install decompyle3 + uncompyle6 into isolated user venv', 'Install pycdc (https://github.com/zrax/pycdc) or pip install decompyle3 uncompyle6')
        elif kind == 'nsis':
            if not tools_state.get('_7z', (False, ''))[0]:
                add('7z', kind, 'manual', 'system package required for NSIS extraction', _pkg_hint('p7zip-full', 'p7zip'))
        elif kind == 'inno':
            if not tools_state.get('_inno', (False, ''))[0]:
                add('innoextract', kind, 'manual', 'system package required for Inno Setup extraction', _pkg_hint('innoextract', 'innoextract'))
        elif kind == 'upx':
            if not shutil.which('upx'):
                add('upx', kind, 'manual', 'system package required to unpack UPX binaries', _pkg_hint('upx-ucl', 'upx'))
        elif kind == 'deobfuscate':
            if not (os.environ.get('DOTNET_DEOBFUSCATOR') or shutil.which('de4dot-cex') or shutil.which('de4dot')):
                add('de4dot', kind, 'manual', 'install de4dot / de4dot-cex or set DOTNET_DEOBFUSCATOR', 'Install de4dot / de4dot-cex on PATH or set DOTNET_DEOBFUSCATOR="tool {in} {out}"')

    return list(by_tool.values())


def download_and_verify(url, dest, expected_sha256=None, timeout=120):
    """Download URL to dest, verifying SHA-256 digest if expected_sha256 is provided."""
    os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    h = hashlib.sha256()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, 'wb') as out_fh:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                out_fh.write(chunk)
    except Exception:
        if os.path.exists(dest):
            os.unlink(dest)
        raise

    digest = h.hexdigest().lower()
    if expected_sha256:
        want = expected_sha256.lower()
        if want.startswith('sha256:'):
            want = want.split(':', 1)[1]
        if digest != want:
            os.unlink(dest)
            raise ValueError(f'SHA-256 mismatch for {url}: got {digest}, expected {want}')
    return digest


def _github_latest_asset(repo, match_fn):
    api_url = f'https://api.github.com/repos/{repo}/releases/latest'
    req = urllib.request.Request(api_url, headers={'User-Agent': USER_AGENT, 'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(req, timeout=30) as resp:
        rel = json.loads(resp.read().decode('utf-8'))
    for asset in rel.get('assets', []):
        name = asset.get('name', '')
        if match_fn(name):
            return asset.get('browser_download_url'), asset.get('digest')
    raise RuntimeError(f'No matching release asset found for {repo}')


def _safe_extract_zip(zip_path, dest_dir):
    root = os.path.realpath(dest_dir)
    os.makedirs(root, exist_ok=True)
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for info in zf.infolist():
            name = info.filename.replace('\\', '/')
            if not name or name.startswith('/') or '..' in name.split('/'):
                continue
            target = os.path.realpath(os.path.join(root, name))
            if not (target == root or target.startswith(root + os.sep)):
                continue
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info, 'r') as src_fh, open(target, 'wb') as out_fh:
                    shutil.copyfileobj(src_fh, out_fh)


def _safe_extract_tar(tar_path, dest_dir):
    root = os.path.realpath(dest_dir)
    os.makedirs(root, exist_ok=True)
    with tarfile.open(tar_path, 'r:*') as tf:
        for member in tf.getmembers():
            name = member.name.replace('\\', '/')
            if not name or name.startswith('/') or '..' in name.split('/'):
                continue
            target = os.path.realpath(os.path.join(root, name))
            if not (target == root or target.startswith(root + os.sep)):
                continue
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            elif member.isfile():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src_fh = tf.extractfile(member)
                if src_fh is not None:
                    with src_fh, open(target, 'wb') as out_fh:
                        shutil.copyfileobj(src_fh, out_fh)
                    if member.mode & 0o111:
                        os.chmod(target, os.stat(target).st_mode | stat.S_IEXEC)


def _link_executable(src, dest):
    os.chmod(src, os.stat(src).st_mode | stat.S_IEXEC)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.lexists(dest):
        os.unlink(dest)
    os.symlink(src, dest)


def install_jadx(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'jadx')
    bin_dir = get_bin_dir(tools_dir)
    try:
        if not download_url:
            download_url, digest = _github_latest_asset(
                'skylot/jadx',
                lambda n: n.startswith('jadx-') and n.endswith('.zip') and 'gui' not in n and 'jre' not in n,
            )
            if not expected_sha256:
                expected_sha256 = digest
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, 'jadx.zip')
            download_and_verify(download_url, zpath, expected_sha256=expected_sha256)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_zip(zpath, opt_dir)
        jadx_bin = os.path.join(opt_dir, 'bin', 'jadx')
        if not os.path.isfile(jadx_bin):
            return (False, 'jadx zip did not contain bin/jadx')
        _link_executable(jadx_bin, os.path.join(bin_dir, 'jadx'))
        return (True, f'installed jadx into {opt_dir}')
    except Exception as exc:
        return (False, f'jadx install failed: {exc}')


def install_wabt(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'wabt')
    bin_dir = get_bin_dir(tools_dir)
    try:
        if not download_url:
            tag = _wabt_asset_tag()
            if not tag:
                return (False, 'no prebuilt wabt release for this platform')
            download_url, digest = _github_latest_asset(
                'WebAssembly/wabt',
                lambda n: n.endswith('.tar.gz') and (tag in n or (tag == 'linux-x64' and 'ubuntu' in n)),
            )
            if not expected_sha256:
                expected_sha256 = digest
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, 'wabt.tar.gz')
            download_and_verify(download_url, tpath, expected_sha256=expected_sha256)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_tar(tpath, opt_dir)
        linked = []
        for dp, _, fs in os.walk(opt_dir):
            for name in ('wasm-decompile', 'wasm2c', 'wasm-objdump'):
                if name in fs:
                    _link_executable(os.path.join(dp, name), os.path.join(bin_dir, name))
                    linked.append(name)
        if not linked:
            return (False, 'wabt archive did not contain wasm-decompile/wasm2c')
        return (True, f"installed wabt ({', '.join(sorted(set(linked)))}) into {opt_dir}")
    except Exception as exc:
        return (False, f'wabt install failed: {exc}')


def install_unluac(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'unluac')
    bin_dir = get_bin_dir(tools_dir)
    jar_dest = os.path.join(opt_dir, 'unluac.jar')
    try:
        url = download_url or UNLUAC_DEFAULT_URL
        download_and_verify(url, jar_dest, expected_sha256=expected_sha256)
        os.makedirs(bin_dir, exist_ok=True)
        shim = os.path.join(bin_dir, 'unluac')
        with open(shim, 'w', encoding='utf-8') as fh:
            fh.write(f'#!/bin/bash\nexec java -jar "{jar_dest}" "$@"\n')
        os.chmod(shim, os.stat(shim).st_mode | stat.S_IEXEC)
        return (True, f'installed unluac into {opt_dir}')
    except Exception as exc:
        return (False, f'unluac install failed: {exc}')


def install_ilspycmd(tools_dir):
    dotnet = shutil.which('dotnet')
    if not dotnet:
        return (False, 'dotnet SDK not found on PATH')
    bin_dir = get_bin_dir(tools_dir)
    os.makedirs(bin_dir, exist_ok=True)
    proc = subprocess.run(
        [dotnet, 'tool', 'install', '--tool-path', bin_dir, 'ilspycmd'],
        capture_output=True, text=True,
    )
    if proc.returncode == 0 and os.path.isfile(os.path.join(bin_dir, 'ilspycmd')):
        return (True, f'installed ilspycmd into {bin_dir}')
    return (False, f'ilspycmd install failed: {(proc.stderr or proc.stdout).strip()}')


def install_pyc(tools_dir):
    venv_dir = os.path.join(tools_dir, 'venv')
    bin_dir = get_bin_dir(tools_dir)
    os.makedirs(bin_dir, exist_ok=True)
    if not os.path.isfile(os.path.join(venv_dir, 'bin', 'pip')):
        r = subprocess.run([sys.executable, '-m', 'venv', venv_dir], capture_output=True, text=True)
        if r.returncode != 0:
            return (False, f'venv creation failed: {r.stderr.strip()}')
    pip = os.path.join(venv_dir, 'bin', 'pip')
    r2 = subprocess.run([pip, 'install', '-q', 'decompyle3', 'uncompyle6'], capture_output=True, text=True)
    linked = []
    for name in ('decompyle3', 'uncompyle6'):
        p = os.path.join(venv_dir, 'bin', name)
        if os.path.isfile(p):
            _link_executable(p, os.path.join(bin_dir, name))
            linked.append(name)
    if linked:
        return (True, f"installed {', '.join(linked)} into {venv_dir}")
    return (False, f'pyc tool install failed: {(r2.stderr or r2.stdout).strip()}')


def install_tool(tool_name, tools_dir=None):
    tdir = tools_dir or get_tools_dir()
    handlers = {
        'jadx': install_jadx,
        'wabt': install_wabt,
        'unluac': install_unluac,
        'ilspycmd': install_ilspycmd,
        'pyc': install_pyc,
    }
    fn = handlers.get(tool_name)
    if not fn:
        return (False, f'no automatic user-space installer for {tool_name}')
    return fn(tdir)
