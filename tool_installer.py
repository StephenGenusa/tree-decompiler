#!/usr/bin/env python3
"""On-demand user-space installer for optional tree-decompiler backends.

Default behavior in runner.py is AUTO_INSTALL_TOOLS=0 (disabled).
When explicitly opted into (--auto-install-tools / AUTO_INSTALL_TOOLS=1), installs ONLY
the missing tools needed for binary formats actually found in the target directory into
a self-contained user directory (~/.local/share/tree-decompiler by default, override via
TREE_DECOMPILER_TOOLS_DIR).

All binary/archive downloads are locked to explicit official upstream release URLs with
hardcoded SHA-256 checksums, and NuGet/PyPI packages are pinned to exact versions.
Never invokes sudo; system-only packages print manual install hints.
"""
import hashlib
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

# Hardcoded official release URLs + verified SHA-256 checksums (no rolling "latest" fetches)
PINNED_RELEASES = {
    'jadx': {
        'version': '1.5.7',
        'url': 'https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip',
        'sha256': '1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3',
    },
    'wabt': {
        'version': '1.0.42',
        'platforms': {
            'linux-x64': (
                'https://github.com/WebAssembly/wabt/releases/download/1.0.42/wabt-1.0.42-linux-x64.tar.gz',
                '84895407a6bbb80e918f33b16b2fb2206021c150b6bc9ff6f761263a745ab131',
            ),
            'linux-arm64': (
                'https://github.com/WebAssembly/wabt/releases/download/1.0.42/wabt-1.0.42-linux-arm64.tar.gz',
                'a7632c1cc66f70886441842ecf5a2ffa91a98c79e026059458451234ad013ea8',
            ),
            'macos-arm64': (
                'https://github.com/WebAssembly/wabt/releases/download/1.0.42/wabt-1.0.42-macos-arm64.tar.gz',
                '3f654779b436c628db3ca4323c51538815f5fbc887a6d5f3bb1c18d36281e240',
            ),
        },
    },
    'upx': {
        'version': '5.3.1',
        'platforms': {
            'linux-x64': (
                'https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-amd64_linux.tar.xz',
                'a559745c9de96101f77cab4a71c396556181b748fcade73e51cc5a6268dcecad',
            ),
            'linux-arm64': (
                'https://github.com/upx/upx/releases/download/v5.3.1/upx-5.3.1-arm64_linux.tar.xz',
                'e227cff8f0458b9754c9fa8747d094237b34be0ad5466d6fc89d7cee542963a8',
            ),
        },
    },
    'unluac': {
        'version': '2023_12_24',
        'url': 'https://sourceforge.net/projects/unluac/files/Unstable/unluac_2023_12_24.jar/download',
        'sha256': '65fcab564745fd5155bae01cad03756efee14e4c60c35edcd277b07ce0d9b1e2',
    },
    'de4dotEx': {
        'version': '3.12.0',
        'platforms': {
            'linux-x64': (
                'https://github.com/GDATAAdvancedAnalytics/de4dotEx/releases/download/3.12.0/de4dotEx-3.12.0-net10.0-linux-x64.zip',
                '94d5b772524c49c5f80634889ac36999af5a96fd7b5975ea8c83441bd3123552',
            ),
        },
    },
    'netreactorslayer': {
        'version': '6.4.0.0',
        'platforms': {
            'linux-x64': (
                'https://github.com/SychicBoy/NETReactorSlayer/releases/download/v6.4.0.0/NETReactorSlayer.CLI-net6.0-linux64.zip',
                '3aed0f45bc6dd4e65dbf239eaf6af6255b8408b9cc281de22846bfa931822493',
            ),
            'linux-arm64': (
                'https://github.com/SychicBoy/NETReactorSlayer/releases/download/v6.4.0.0/NETReactorSlayer.CLI-net6.0-linux-arm64.zip',
                '03172b027f21bd765df7e2ee9c3129c7efb80c03e3d274fffa7b56995283c618',
            ),
            'macos-x64': (
                'https://github.com/SychicBoy/NETReactorSlayer/releases/download/v6.4.0.0/NETReactorSlayer.CLI-net6.0-osx64.zip',
                '3fb26d4d53970ae7606b2fc5729e421c84c9f68c64d576ff909612330c857f69',
            ),
        },
    },
    'ilspycmd': {
        'version': '11.2.0.10050',
    },
    'pycdc': {
        'version': 'b428976',
        'url': 'https://github.com/zrax/pycdc/archive/b4289760970dbc399684f1e155ec6d1ea1cc787e.tar.gz',
        'sha256': 'd7d8c53d37a1a586097145b532fca02535db2f2f0999b3b1e910133c9941bf31',
    },
    'pyc': {
        'packages': ['uncompyle6==3.9.3', 'decompyle3==3.9.3'],
    },
}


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


def _platform_tag():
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


def has_cpp_toolchain():
    """Return True if cmake and a C++ compiler are available to build pycdc from source."""
    has_cmake = bool(shutil.which('cmake'))
    has_cxx = bool(shutil.which('c++') or shutil.which('g++') or shutil.which('clang++'))
    return has_cmake and has_cxx


def plan_missing_tools(needed_kinds, tools_state):
    """Build a deduplicated, on-demand install plan for missing tools actually needed."""
    has_java = bool(shutil.which('java'))
    has_dotnet = bool(shutil.which('dotnet'))
    plat = _platform_tag()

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
                v = PINNED_RELEASES['jadx']['version']
                if has_java:
                    add('jadx', kind, 'auto', f'download pinned skylot/jadx v{v} zip (SHA-256 verified)', f'Install jadx v{v} from https://github.com/skylot/jadx/releases')
                else:
                    add('jadx', kind, 'manual', 'requires Java runtime first', f'Install JDK 11+ and jadx v{v} (https://github.com/skylot/jadx/releases)')
        elif kind == 'wasm':
            if not tools_state.get('wasm', (False, ''))[0]:
                v = PINNED_RELEASES['wabt']['version']
                if plat in PINNED_RELEASES['wabt']['platforms']:
                    add('wabt', kind, 'auto', f'download pinned WebAssembly/wabt {v} ({plat}, SHA-256 verified)', _pkg_hint('wabt', 'wabt'))
                else:
                    add('wabt', kind, 'manual', f'no pinned wabt {v} tarball for {plat or sys.platform}', _pkg_hint('wabt', 'wabt'))
        elif kind == 'lua':
            if not tools_state.get('lua', (False, ''))[0]:
                v = PINNED_RELEASES['unluac']['version']
                if has_java:
                    add('unluac', kind, 'auto', f'download pinned unluac {v} jar (SHA-256 verified)', 'Download unluac.jar (https://sourceforge.net/projects/unluac/) or install luadec')
                else:
                    add('unluac', kind, 'manual', 'requires Java runtime first', 'Install Java + unluac.jar or luadec')
        elif kind == 'dotnet':
            if not tools_state.get('dotnet', (False, ''))[0]:
                v = PINNED_RELEASES['ilspycmd']['version']
                if has_dotnet:
                    add('ilspycmd', kind, 'auto', f'install pinned ilspycmd {v} into user tools dir via dotnet CLI', f'dotnet tool install -g ilspycmd --version {v}')
                else:
                    add('ilspycmd', kind, 'manual', '.NET SDK not found on PATH', f'Install .NET SDK and run `dotnet tool install -g ilspycmd --version {v}`, or ' + _pkg_hint('mono-devel', 'mono'))
        elif kind == 'pyc':
            if not tools_state.get('pyc', (False, ''))[0]:
                pkgs = ', '.join(PINNED_RELEASES['pyc']['packages'])
                if has_cpp_toolchain():
                    v = PINNED_RELEASES['pycdc']['version']
                    add('pyc', kind, 'auto', f'build pinned zrax/pycdc ({v}, SHA-256 verified) + install {pkgs} fallbacks', f'Build pycdc (https://github.com/zrax/pycdc) or pip install {pkgs}')
                else:
                    add('pyc', kind, 'auto', f'install pinned {pkgs} into isolated user venv (install cmake+g++ to also build pycdc)', f'Install pycdc (https://github.com/zrax/pycdc) or pip install {pkgs}')
        elif kind == 'upx':
            if not shutil.which('upx'):
                v = PINNED_RELEASES['upx']['version']
                if plat in PINNED_RELEASES['upx']['platforms']:
                    add('upx', kind, 'auto', f'download pinned upx/upx v{v} ({plat}, SHA-256 verified)', _pkg_hint('upx-ucl', 'upx'))
                else:
                    add('upx', kind, 'manual', 'system package required to unpack UPX binaries', _pkg_hint('upx-ucl', 'upx'))
        elif kind == 'nsis':
            if not tools_state.get('_7z', (False, ''))[0]:
                add('7z', kind, 'manual', 'system package required for NSIS extraction', _pkg_hint('p7zip-full', 'p7zip'))
        elif kind == 'inno':
            if not tools_state.get('_inno', (False, ''))[0]:
                add('innoextract', kind, 'manual', 'system package required for Inno Setup extraction', _pkg_hint('innoextract', 'innoextract'))
        elif kind == 'appimage':
            if not tools_state.get('_unsquashfs', (False, ''))[0]:
                add('unsquashfs', kind, 'manual', 'system package required for static AppImage SquashFS extraction', _pkg_hint('squashfs-tools', 'squashfs'))
        elif kind == 'deobfuscate':
            if not (os.environ.get('DOTNET_DEOBFUSCATOR') or shutil.which('de4dotEx') or shutil.which('de4dot-cex') or shutil.which('de4dot') or shutil.which('asmresolver-clean')):
                v = PINNED_RELEASES['de4dotEx']['version']
                if plat in PINNED_RELEASES['de4dotEx']['platforms']:
                    add('de4dotEx', kind, 'auto', f'download pinned GDATAAdvancedAnalytics/de4dotEx v{v} ({plat}, SHA-256 verified)', f'Install de4dotEx v{v} from https://github.com/GDATAAdvancedAnalytics/de4dotEx/releases')
                else:
                    add('de4dotEx', kind, 'manual', f'no pinned de4dotEx v{v} binary for {plat or sys.platform}', 'Build GDATAAdvancedAnalytics/de4dotEx from source or set DOTNET_DEOBFUSCATOR="tool {in} {out}"')
        elif kind == 'netreactor':
            if not shutil.which('NETReactorSlayer.CLI'):
                v = PINNED_RELEASES['netreactorslayer']['version']
                if plat in PINNED_RELEASES['netreactorslayer']['platforms']:
                    add('netreactorslayer', kind, 'auto', f'download pinned SychicBoy/NETReactorSlayer v{v} ({plat}, SHA-256 verified)', f'Install NETReactorSlayer v{v} from https://github.com/SychicBoy/NETReactorSlayer/releases')
                else:
                    add('netreactorslayer', kind, 'manual', f'no pinned NETReactorSlayer v{v} binary for {plat or sys.platform}', 'Install NETReactorSlayer from https://github.com/SychicBoy/NETReactorSlayer/releases')

    return list(by_tool.values())


def download_and_verify(url, dest, expected_sha256, timeout=120):
    """Download URL to dest and require a matching SHA-256 digest."""
    if not expected_sha256:
        raise ValueError(f'Refusing unverified download without expected SHA-256: {url}')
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
    want = expected_sha256.lower()
    if want.startswith('sha256:'):
        want = want.split(':', 1)[1]
    if digest != want:
        os.unlink(dest)
        raise ValueError(f'SHA-256 mismatch for {url}: got {digest}, expected {want}')
    return digest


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
    pin = PINNED_RELEASES['jadx']
    try:
        url = download_url or pin['url']
        sha = expected_sha256 or pin['sha256']
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, 'jadx.zip')
            download_and_verify(url, zpath, expected_sha256=sha)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_zip(zpath, opt_dir)
        jadx_bin = os.path.join(opt_dir, 'bin', 'jadx')
        if not os.path.isfile(jadx_bin):
            return (False, 'jadx zip did not contain bin/jadx')
        _link_executable(jadx_bin, os.path.join(bin_dir, 'jadx'))
        return (True, f"installed jadx v{pin['version']} into {opt_dir}")
    except Exception as exc:
        return (False, f'jadx install failed: {exc}')


def install_wabt(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'wabt')
    bin_dir = get_bin_dir(tools_dir)
    pin = PINNED_RELEASES['wabt']
    try:
        if download_url:
            url, sha = download_url, expected_sha256
        else:
            plat = _platform_tag()
            entry = pin['platforms'].get(plat)
            if not entry:
                return (False, f"no pinned wabt {pin['version']} release for {plat or sys.platform}")
            url, sha = entry
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, 'wabt.tar.gz')
            download_and_verify(url, tpath, expected_sha256=sha)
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
        return (True, f"installed wabt {pin['version']} ({', '.join(sorted(set(linked)))}) into {opt_dir}")
    except Exception as exc:
        return (False, f'wabt install failed: {exc}')


def install_upx(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'upx')
    bin_dir = get_bin_dir(tools_dir)
    pin = PINNED_RELEASES['upx']
    try:
        if download_url:
            url, sha = download_url, expected_sha256
        else:
            plat = _platform_tag()
            entry = pin['platforms'].get(plat)
            if not entry:
                return (False, f"no pinned upx v{pin['version']} release for {plat or sys.platform}")
            url, sha = entry
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, 'upx.tar.xz')
            download_and_verify(url, tpath, expected_sha256=sha)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_tar(tpath, opt_dir)
        upx_bin = None
        for dp, _, fs in os.walk(opt_dir):
            if 'upx' in fs:
                upx_bin = os.path.join(dp, 'upx')
                break
        if not upx_bin:
            return (False, 'upx archive did not contain upx binary')
        _link_executable(upx_bin, os.path.join(bin_dir, 'upx'))
        return (True, f"installed upx v{pin['version']} into {opt_dir}")
    except Exception as exc:
        return (False, f'upx install failed: {exc}')


def install_unluac(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'unluac')
    bin_dir = get_bin_dir(tools_dir)
    jar_dest = os.path.join(opt_dir, 'unluac.jar')
    pin = PINNED_RELEASES['unluac']
    try:
        url = download_url or pin['url']
        sha = expected_sha256 or pin['sha256']
        download_and_verify(url, jar_dest, expected_sha256=sha)
        os.makedirs(bin_dir, exist_ok=True)
        shim = os.path.join(bin_dir, 'unluac')
        with open(shim, 'w', encoding='utf-8') as fh:
            fh.write(f'#!/bin/bash\nexec java -jar "{jar_dest}" "$@"\n')
        os.chmod(shim, os.stat(shim).st_mode | stat.S_IEXEC)
        return (True, f"installed unluac {pin['version']} into {opt_dir}")
    except Exception as exc:
        return (False, f'unluac install failed: {exc}')


def install_ilspycmd(tools_dir):
    dotnet = shutil.which('dotnet')
    if not dotnet:
        return (False, 'dotnet SDK not found on PATH')
    bin_dir = get_bin_dir(tools_dir)
    os.makedirs(bin_dir, exist_ok=True)
    ver = PINNED_RELEASES['ilspycmd']['version']
    proc = subprocess.run(
        [dotnet, 'tool', 'install', '--tool-path', bin_dir, 'ilspycmd', '--version', ver],
        capture_output=True, text=True,
    )
    if proc.returncode == 0 and os.path.isfile(os.path.join(bin_dir, 'ilspycmd')):
        return (True, f'installed ilspycmd {ver} into {bin_dir}')
    return (False, f'ilspycmd install failed: {(proc.stderr or proc.stdout).strip()}')


def install_pycdc(tools_dir, download_url=None, expected_sha256=None):
    if not has_cpp_toolchain():
        return (False, 'cmake and a C++ compiler (g++/clang++) are required to build pycdc')
    opt_dir = os.path.join(tools_dir, 'opt', 'pycdc')
    bin_dir = get_bin_dir(tools_dir)
    pin = PINNED_RELEASES['pycdc']
    try:
        url = download_url or pin['url']
        sha = expected_sha256 or pin['sha256']
        with tempfile.TemporaryDirectory() as tmp:
            tpath = os.path.join(tmp, 'pycdc.tar.gz')
            src_root = os.path.join(tmp, 'src')
            download_and_verify(url, tpath, expected_sha256=sha)
            _safe_extract_tar(tpath, src_root)
            cmake_dir = None
            for dp, _, fs in os.walk(src_root):
                if 'CMakeLists.txt' in fs:
                    cmake_dir = dp
                    break
            if not cmake_dir:
                return (False, 'pycdc archive did not contain CMakeLists.txt')
            build_dir = os.path.join(tmp, 'build')
            gen_args = ['-G', 'Ninja'] if shutil.which('ninja') else []
            r1 = subprocess.run(
                ['cmake', '-S', cmake_dir, '-B', build_dir, *gen_args, '-DCMAKE_BUILD_TYPE=Release'],
                capture_output=True, text=True,
            )
            if r1.returncode != 0:
                return (False, f'pycdc cmake configure failed: {(r1.stderr or r1.stdout).strip()}')
            r2 = subprocess.run(['cmake', '--build', build_dir], capture_output=True, text=True)
            if r2.returncode != 0:
                return (False, f'pycdc build failed: {(r2.stderr or r2.stdout).strip()}')
            built_pycdc = os.path.join(build_dir, 'pycdc')
            if not os.path.isfile(built_pycdc):
                return (False, 'pycdc build did not produce pycdc executable')
            os.makedirs(opt_dir, exist_ok=True)
            shutil.copy2(built_pycdc, os.path.join(opt_dir, 'pycdc'))
            _link_executable(os.path.join(opt_dir, 'pycdc'), os.path.join(bin_dir, 'pycdc'))
            built_pycdas = os.path.join(build_dir, 'pycdas')
            if os.path.isfile(built_pycdas):
                shutil.copy2(built_pycdas, os.path.join(opt_dir, 'pycdas'))
                _link_executable(os.path.join(opt_dir, 'pycdas'), os.path.join(bin_dir, 'pycdas'))
        return (True, f"built pycdc ({pin['version']}) into {opt_dir}")
    except Exception as exc:
        return (False, f'pycdc install failed: {exc}')


def install_pyc(tools_dir):
    results = []
    any_ok = False
    if has_cpp_toolchain():
        ok_cpp, msg_cpp = install_pycdc(tools_dir)
        results.append(msg_cpp)
        if ok_cpp:
            any_ok = True

    venv_dir = os.path.join(tools_dir, 'venv')
    bin_dir = get_bin_dir(tools_dir)
    os.makedirs(bin_dir, exist_ok=True)
    py_exe = next((shutil.which(p) for p in ('python3.8', 'python3.10', 'python3.11', 'python3.9') if shutil.which(p)), sys.executable)
    if not os.path.isfile(os.path.join(venv_dir, 'bin', 'pip')):
        r = subprocess.run([py_exe, '-m', 'venv', venv_dir], capture_output=True, text=True)
        if r.returncode != 0:
            results.append(f'venv creation failed: {r.stderr.strip()}')
            return (any_ok, '; '.join(results))
    pip = os.path.join(venv_dir, 'bin', 'pip')
    pkgs = PINNED_RELEASES['pyc']['packages']
    r2 = subprocess.run([pip, 'install', '-q', *pkgs], capture_output=True, text=True)
    linked = []
    for name in ('uncompyle6', 'decompyle3'):
        p = os.path.join(venv_dir, 'bin', name)
        if os.path.isfile(p):
            _link_executable(p, os.path.join(bin_dir, name))
            linked.append(name)
    if linked:
        any_ok = True
        results.append(f"installed {', '.join(pkgs)} into {venv_dir}")
    else:
        results.append(f'pyc venv install failed: {(r2.stderr or r2.stdout).strip()}')
    return (any_ok, '; '.join(results))


def install_de4dotex(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'de4dotEx')
    bin_dir = get_bin_dir(tools_dir)
    pin = PINNED_RELEASES['de4dotEx']
    try:
        if download_url:
            url, sha = download_url, expected_sha256
        else:
            plat = _platform_tag()
            entry = pin['platforms'].get(plat)
            if not entry:
                return (False, f"no pinned de4dotEx v{pin['version']} release for {plat or sys.platform}")
            url, sha = entry
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, 'de4dotEx.zip')
            download_and_verify(url, zpath, expected_sha256=sha)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_zip(zpath, opt_dir)
        exe_bin = None
        dll_bin = None
        for dp, _, fs in os.walk(opt_dir):
            for cand in ('de4dotEx', 'de4dot'):
                if cand in fs and not exe_bin:
                    exe_bin = os.path.join(dp, cand)
            for cand in ('de4dotEx.dll', 'de4dot.dll'):
                if cand in fs and not dll_bin:
                    dll_bin = os.path.join(dp, cand)
        os.makedirs(bin_dir, exist_ok=True)
        shim = os.path.join(bin_dir, 'de4dotEx')
        if exe_bin:
            _link_executable(exe_bin, shim)
        elif dll_bin:
            with open(shim, 'w', encoding='utf-8') as fh:
                fh.write(f'#!/bin/bash\nDOTNET="$(command -v dotnet 2>/dev/null || echo /snap/bin/dotnet)"\nexec "$DOTNET" "{dll_bin}" "$@"\n')
            os.chmod(shim, os.stat(shim).st_mode | stat.S_IEXEC)
        else:
            return (False, 'de4dotEx zip did not contain de4dotEx/de4dot executable or dll')
        return (True, f"installed de4dotEx v{pin['version']} into {opt_dir}")
    except Exception as exc:
        return (False, f'de4dotEx install failed: {exc}')


def install_netreactorslayer(tools_dir, download_url=None, expected_sha256=None):
    opt_dir = os.path.join(tools_dir, 'opt', 'netreactorslayer')
    bin_dir = get_bin_dir(tools_dir)
    pin = PINNED_RELEASES['netreactorslayer']
    try:
        if download_url:
            url, sha = download_url, expected_sha256
        else:
            plat = _platform_tag()
            entry = pin['platforms'].get(plat)
            if not entry:
                return (False, f"no pinned NETReactorSlayer v{pin['version']} release for {plat or sys.platform}")
            url, sha = entry
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, 'nrs.zip')
            download_and_verify(url, zpath, expected_sha256=sha)
            if os.path.exists(opt_dir):
                shutil.rmtree(opt_dir)
            _safe_extract_zip(zpath, opt_dir)
        cli_bin = None
        for dp, _, fs in os.walk(opt_dir):
            if 'NETReactorSlayer.CLI' in fs:
                cli_bin = os.path.join(dp, 'NETReactorSlayer.CLI')
                break
        if not cli_bin:
            return (False, 'NETReactorSlayer archive did not contain NETReactorSlayer.CLI')
        _link_executable(cli_bin, os.path.join(bin_dir, 'NETReactorSlayer.CLI'))
        return (True, f"installed NETReactorSlayer v{pin['version']} into {opt_dir}")
    except Exception as exc:
        return (False, f'NETReactorSlayer install failed: {exc}')


def install_asmresolver_clean(tools_dir):
    dotnet = shutil.which('dotnet') or ('/snap/bin/dotnet' if os.access('/snap/bin/dotnet', os.X_OK) else None)
    if not dotnet:
        return (False, 'dotnet SDK not found on PATH')
    repo_root = os.path.dirname(os.path.abspath(__file__))
    csproj = os.path.join(repo_root, 'tools', 'asmresolver-clean', 'asmresolver-clean.csproj')
    if not os.path.isfile(csproj):
        return (False, f'csproj not found: {csproj}')
    opt_dir = os.path.join(tools_dir, 'opt', 'asmresolver-clean')
    bin_dir = get_bin_dir(tools_dir)
    proc = subprocess.run([dotnet, 'publish', csproj, '-c', 'Release', '-o', opt_dir], capture_output=True, text=True)
    dll_path = os.path.join(opt_dir, 'asmresolver-clean.dll')
    if proc.returncode != 0 or not os.path.isfile(dll_path):
        return (False, f'asmresolver-clean build failed: {(proc.stderr or proc.stdout).strip()}')
    os.makedirs(bin_dir, exist_ok=True)
    shim = os.path.join(bin_dir, 'asmresolver-clean')
    with open(shim, 'w', encoding='utf-8') as fh:
        fh.write(f'#!/bin/bash\nDOTNET="$(command -v dotnet 2>/dev/null || echo /snap/bin/dotnet)"\nexec "$DOTNET" "{dll_path}" "$@"\n')
    os.chmod(shim, os.stat(shim).st_mode | stat.S_IEXEC)
    return (True, f'built asmresolver-clean into {opt_dir}')


def install_tool(tool_name, tools_dir=None):
    tdir = tools_dir or get_tools_dir()
    handlers = {
        'jadx': install_jadx,
        'wabt': install_wabt,
        'upx': install_upx,
        'unluac': install_unluac,
        'de4dotEx': install_de4dotex,
        'netreactorslayer': install_netreactorslayer,
        'asmresolver-clean': install_asmresolver_clean,
        'ilspycmd': install_ilspycmd,
        'pycdc': install_pycdc,
        'pyc': install_pyc,
    }
    fn = handlers.get(tool_name)
    if not fn:
        return (False, f'no automatic user-space installer for {tool_name}')
    return fn(tdir)
