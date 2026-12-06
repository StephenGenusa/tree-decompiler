#!/usr/bin/env python3
"""Interactive & batch orchestrator for tree-decompiler.

Features:
  - Pre-analysis dashboard (environment/tool readiness, RAM warning, per-kind table,
    largest native outliers, and initial makespan ETA range)
  - --dry-run / --plan mode (inspect full report with zero disk writes)
  - Live TTY progress bars + active-worker timers + byte/startup calibrated ETA
    (degrades cleanly to plain lines when piped or with --no-progress)
  - Clean Ctrl-C shutdown (terminates child Ghidra process groups cleanly)
  - Actionable end-of-run summary
"""
import argparse
import collections
import concurrent.futures
import fnmatch
import glob
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

import classify  # noqa: E402
import ghidra_machines  # noqa: E402
import progress  # noqa: E402
import tool_installer  # noqa: E402
import unpackers  # noqa: E402


# --- Environment & resource helpers ---

def resolve_ghidra_dir():
    env_dir = os.environ.get('GHIDRA_INSTALL_DIR', '').strip()
    if env_dir:
        return env_dir
    ah = shutil.which('analyzeHeadless')
    if ah:
        return os.path.dirname(os.path.dirname(os.path.realpath(ah)))
    candidates = glob.glob(os.path.expanduser('~/Projects/ghidra_*_PUBLIC')) + glob.glob('/opt/ghidra*')
    candidates = [c for c in candidates if os.path.isdir(c)]
    if candidates:
        candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        return candidates[0]
    return ''


def read_ghidra_version(ghidra_dir):
    if not ghidra_dir:
        return None
    props = os.path.join(ghidra_dir, 'Ghidra', 'application.properties')
    try:
        with open(props, 'r', encoding='utf-8', errors='replace') as fh:
            for line in fh:
                if line.startswith('application.version='):
                    return line.split('=', 1)[1].strip()
    except OSError:
        pass
    return None


def list_ghidra_extensions(ghidra_dir):
    if not ghidra_dir:
        return []
    ext_dir = os.path.join(ghidra_dir, 'Ghidra', 'Extensions')
    if not os.path.isdir(ext_dir):
        return []
    return sorted(
        d for d in os.listdir(ext_dir)
        if os.path.isdir(os.path.join(ext_dir, d))
    )


def parse_mem_bytes(spec):
    m = re.match(r'^\s*(\d+(?:\.\d+)?)\s*([kKmMgGtT]?)[bB]?\s*$', str(spec or ''))
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).upper()
    mult = {'': 1, 'K': 1024, 'M': 1024 ** 2, 'G': 1024 ** 3, 'T': 1024 ** 4}[unit]
    return int(val * mult)


def get_host_ram_bytes():
    try:
        with open('/proc/meminfo', 'r', encoding='ascii', errors='ignore') as fh:
            for line in fh:
                if line.startswith('MemTotal:'):
                    parts = line.split()
                    return int(parts[1]) * 1024
    except OSError:
        pass
    try:
        return os.sysconf('SC_PHYS_PAGES') * os.sysconf('SC_PAGE_SIZE')
    except (AttributeError, ValueError, OSError):
        return None


def check_ram_warning(jobs, maxmem_str, host_ram_bytes=None):
    per_job = parse_mem_bytes(maxmem_str)
    if not per_job:
        return None
    if host_ram_bytes is None:
        host_ram_bytes = get_host_ram_bytes()
    if not host_ram_bytes:
        return None
    budget = jobs * per_job
    if budget > host_ram_bytes:
        budget_gb = budget / (1024 ** 3)
        host_gb = host_ram_bytes / (1024 ** 3)
        return (
            f'warning: JOBS ({jobs}) × GHIDRA_HEADLESS_MAXMEM ({maxmem_str}) = {budget_gb:.1f} GB '
            f'exceeds host RAM ({host_gb:.1f} GB) — consider lowering JOBS'
        )
    return None


def detect_tools():
    home_ilspy = os.path.join(os.environ.get('HOME', ''), '.dotnet', 'tools', 'ilspycmd')
    ilspy = shutil.which('ilspycmd') or (home_ilspy if os.access(home_ilspy, os.X_OK) else None)
    unluac_jar = os.environ.get('UNLUAC_JAR', '')
    has_unluac_jar = bool(unluac_jar and os.path.isfile(unluac_jar) and shutil.which('java'))

    dotnet_mode = os.environ.get('DOTNET_MODE', 'auto')
    has_ik = bool(shutil.which('ikdasm'))
    has_mo = bool(shutil.which('monodis'))
    has_il = has_ik or has_mo or bool(ilspy)
    if dotnet_mode == 'csharp':
        dotnet_ok = bool(ilspy)
        dotnet_label = 'ilspycmd (csharp)' if ilspy else 'missing (ilspycmd)'
    elif dotnet_mode == 'il':
        dotnet_ok = has_il
        dotnet_label = next((t for t, ok in [('ikdasm', has_ik), ('monodis', has_mo), ('ilspycmd -il', bool(ilspy))] if ok), 'missing (ikdasm/monodis/ilspycmd)')
    elif dotnet_mode == 'both':
        dotnet_ok = bool(ilspy) and has_il
        dotnet_label = 'ilspycmd + IL (both)' if dotnet_ok else 'missing (need ilspycmd + IL tool)'
    else:
        dotnet_ok = bool(ilspy) or has_il
        if ilspy:
            dotnet_label = 'ilspycmd (auto: C#)'
        elif has_ik:
            dotnet_label = 'ikdasm (auto: IL fallback)'
        elif has_mo:
            dotnet_label = 'monodis (auto: IL fallback)'
        else:
            dotnet_label = 'missing (ilspycmd/ikdasm/monodis)'

    jadx = bool(shutil.which('jadx'))
    vf = bool(shutil.which('vineflower'))
    cfr = bool(shutil.which('cfr'))
    jvm_ok = jadx or vf or cfr
    jvm_label = next((t for t, ok in [('jadx', jadx), ('vineflower', vf), ('cfr', cfr)] if ok), 'missing (jadx/vineflower/cfr)')

    wasm_dcmp = bool(shutil.which('wasm-decompile'))
    wasm_2c = bool(shutil.which('wasm2c'))
    wasm_obj = bool(shutil.which('wasm-objdump'))
    wasm_ok = wasm_dcmp or wasm_2c or wasm_obj
    wasm_label = next((t for t, ok in [('wasm-decompile', wasm_dcmp), ('wasm2c', wasm_2c), ('wasm-objdump', wasm_obj)] if ok), 'missing (wasm-decompile/wasm2c)')

    pycdc = bool(shutil.which('pycdc'))
    d3 = bool(shutil.which('decompyle3'))
    u6 = bool(shutil.which('uncompyle6'))
    pyc_ok = pycdc or d3 or u6
    pyc_label = next((t for t, ok in [('pycdc', pycdc), ('decompyle3', d3), ('uncompyle6', u6)] if ok), 'missing (pycdc/decompyle3/uncompyle6)')

    unluac = bool(shutil.which('unluac'))
    luadec = bool(shutil.which('luadec'))
    lua_ok = unluac or has_unluac_jar or luadec
    lua_label = next((t for t, ok in [('unluac', unluac), ('unluac.jar', has_unluac_jar), ('luadec', luadec)] if ok), 'missing (unluac/luadec)')

    has_7z = bool(shutil.which('7z') or shutil.which('7zz'))
    has_inno = bool(shutil.which('innoextract'))
    has_unsquashfs = bool(shutil.which('unsquashfs'))
    has_upx = bool(shutil.which('upx'))
    deob_list = [
        t for t in ('de4dotEx', 'NETReactorSlayer.CLI', 'de4dot-cex', 'de4dot', 'asmresolver-clean')
        if shutil.which(t)
    ]
    if os.environ.get('DOTNET_DEOBFUSCATOR'):
        deob_list.insert(0, 'custom')
    has_deob = bool(deob_list)
    bundle_parts = ['built-in (.NET/PyInstaller/SEA)']
    if has_7z:
        bundle_parts.append('7z')
    if has_inno:
        bundle_parts.append('innoextract')
    if has_unsquashfs:
        bundle_parts.append('unsquashfs')

    return {
        'dotnet': (dotnet_ok, dotnet_label),
        'jvm': (jvm_ok, jvm_label),
        'android': (jadx, 'jadx' if jadx else 'missing (jadx)'),
        'wasm': (wasm_ok, wasm_label),
        'pyc': (pyc_ok, pyc_label),
        'lua': (lua_ok, lua_label),
        'asar': (True, 'built-in'),
        'bundles': (True, '+'.join(bundle_parts)),
        '_7z': (has_7z, '7z' if has_7z else 'missing (7z)'),
        '_inno': (has_inno, 'innoextract' if has_inno else 'missing (innoextract)'),
        '_unsquashfs': (has_unsquashfs, 'unsquashfs' if has_unsquashfs else 'missing (unsquashfs)'),
        '_upx': (has_upx, 'upx' if has_upx else 'missing (upx)'),
        '_deob': (has_deob, ','.join(deob_list) if has_deob else 'missing (de4dotEx/NETReactorSlayer/asmresolver-clean)'),
        '_nrs': (bool(shutil.which('NETReactorSlayer.CLI')), 'NETReactorSlayer.CLI' if shutil.which('NETReactorSlayer.CLI') else 'missing'),
    }


def _read_glob_file(path):
    globs = []
    if not path or not os.path.isfile(path):
        return globs
    with open(path, 'r', encoding='utf-8', errors='replace') as fh:
        for line in fh:
            s = line.strip()
            if s and not s.startswith('#'):
                globs.append(s)
    return globs


def load_exclude_globs(use_defaults=True, extra_files=()):
    globs = []
    if use_defaults:
        globs.extend(_read_glob_file(os.path.join(SCRIPT_DIR, 'exclude.txt')))
    for p in extra_files:
        if p:
            globs.extend(_read_glob_file(p))
    return globs


def is_excluded(rel_with_sub, globs):
    low = rel_with_sub.lower()
    return any(fnmatch.fnmatchcase(low, g.lower()) for g in globs)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_hash_index(path):
    index = {}
    if not os.path.isfile(path):
        return index
    with open(path, 'r', encoding='utf-8', errors='replace') as fh:
        for line in fh:
            parts = line.rstrip('\n').split('\t')
            if len(parts) >= 3 and parts[0]:
                index.setdefault(parts[0], (parts[1], parts[2]))
    return index


def append_hash_index(path, h, sub, rel, kind):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'a', encoding='utf-8') as fh:
        fh.write(f'{h}\t{sub}\t{rel}\t{kind}\n')


def dir_disk_usage(root):
    total = 0
    if not os.path.isdir(root):
        return 0
    for dp, _, fs in os.walk(root):
        for f in fs:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total


def scan_target(src, skip_dir, ui):
    """Walk src directory, classifying binaries and updating scan spinner if slow."""
    skip_set = {os.path.abspath(skip_dir), os.path.realpath(skip_dir)}
    items = []
    files_seen = 0
    t0 = time.monotonic()
    last_draw = t0

    for dp, ds, fs in os.walk(src):
        ds[:] = [
            d for d in sorted(ds)
            if os.path.abspath(os.path.join(dp, d)) not in skip_set
            and os.path.realpath(os.path.join(dp, d)) not in skip_set
        ]
        for f in sorted(fs):
            p = os.path.join(dp, f)
            if os.path.islink(p):
                continue
            files_seen += 1
            r = classify.classify_file(p)
            if r:
                kind, mach, fmt = r
                size = os.path.getsize(p)
                rel = os.path.relpath(p, src)
                items.append((kind, mach, fmt, size, rel))
            now = time.monotonic()
            if now - t0 >= 0.3 and now - last_draw >= 0.2:
                ui.update_scan(files_seen, len(items), now - t0)
                last_draw = now

    ui.finish()
    items.sort(key=lambda x: x[4])
    return items


# --- Pre-Analysis Planning & Formatting ---

def _format_mb(val):
    return str(int(val)) if float(val) == int(val) else f'{val:g}'


def _ghidra_cap_reason(max_ghidra_mb):
    return f'exceeds MAX_GHIDRA_MB={_format_mb(max_ghidra_mb)} (set --max-ghidra-mb 0 or MAX_GHIDRA_MB=0 to include)'


def build_plan(targets, supported_set, tools, jobs, maxmem, cpus, ghidra_dir, ghidra_ver, extensions, ui,
               deobfuscate=False, unpack_upx=True, max_ghidra_mb=50.0, skip_resource_dlls=True,
               use_excludes=True, exclude_files=(), pre_scanned=None):
    exclude_globs = load_exclude_globs(use_defaults=use_excludes, extra_files=exclude_files)
    decompile_bundles = os.environ.get('DECOMPILE_BUNDLES', '1') != '0'
    shared_index_path = os.environ.get('HASH_INDEX', '').strip()
    max_ghidra_bytes = int(max_ghidra_mb * 1024 * 1024) if max_ghidra_mb and max_ghidra_mb > 0 else 0
    pending_shared = {}

    target_plans = []
    all_fast_jobs = []
    all_ghidra_jobs = []
    reason_counts = collections.Counter()
    needed_kinds = set()
    obfuscated_dotnet = []
    upx_packed = []
    scanned_cache = {} if pre_scanned is None else pre_scanned

    for target in targets:
        src = os.path.realpath(target)
        sub = os.path.basename(src)
        out = os.path.join(src, 'decompiled')
        idx_path = shared_index_path or os.path.join(out, 'hash_index.tsv')
        existing_index = load_hash_index(idx_path)
        pending = pending_shared if shared_index_path else {}

        if src in scanned_cache:
            items = scanned_cache[src]
        else:
            items = scan_target(src, out, ui)
            scanned_cache[src] = items

        duplicates = []
        excluded = []
        unsupported = []
        t_fast = []
        t_ghidra = []

        # Per-kind stats: [total, total_bytes, run_now, skip_dup_excl, unsup]
        kind_stats = collections.defaultdict(lambda: [0, 0, 0, 0, 0])

        def ghidra_ok(gfmt, mach):
            return (not supported_set) or ((gfmt, mach) in supported_set)

        for kind, mach, fmt, size, rel in items:
            st = kind_stats[kind]
            st[0] += 1
            st[1] += size

            if is_excluded(f'{sub}/{rel}', exclude_globs):
                excluded.append((rel, kind))
                st[3] += 1
                continue

            if skip_resource_dlls and kind == 'managed' and rel.lower().endswith('.resources.dll'):
                excluded.append((rel, kind))
                st[3] += 1
                continue

            full_path = os.path.join(src, rel)
            h = sha256_file(full_path)
            prev = existing_index.get(h) or pending.get(h)
            if prev:
                duplicates.append((rel, kind, prev[0], prev[1]))
                st[3] += 1
                continue
            pending[h] = (sub, rel)

            if kind in ('native', 'elf', 'macho', 'coff'):
                gfmt = 'pe' if kind == 'native' else kind
                if max_ghidra_bytes > 0 and size > max_ghidra_bytes:
                    reason = _ghidra_cap_reason(max_ghidra_mb)
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                    st[4] += 1
                    continue
                is_upx = unpack_upx and kind in ('native', 'elf', 'macho') and unpackers.is_upx_packed(full_path)
                if is_upx:
                    upx_packed.append(rel)
                    if not tools['_upx'][0]:
                        needed_kinds.add('upx')
                if ghidra_ok(gfmt, mach):
                    job = {'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind, 'hash': h, 'index': idx_path, 'sub': sub, 'upx': is_upx}
                    t_ghidra.append(job)
                    st[2] += 1
                else:
                    reason = f'no Ghidra processor for {gfmt.upper()} machine {mach}'
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                    st[4] += 1

            elif kind == 'bundle':
                if decompile_bundles:
                    if fmt.startswith('NSIS') and not tools['_7z'][0]:
                        needed_kinds.add('nsis')
                        reason = f'missing tool for bundle ({fmt}): 7z'
                        unsupported.append((rel, kind, mach, reason))
                        reason_counts[reason] += 1
                        st[4] += 1
                    elif fmt.startswith('INNO') and not tools['_inno'][0]:
                        needed_kinds.add('inno')
                        reason = f'missing tool for bundle ({fmt}): innoextract'
                        unsupported.append((rel, kind, mach, reason))
                        reason_counts[reason] += 1
                        st[4] += 1
                    elif fmt.startswith('APPIMAGE') and not tools['_unsquashfs'][0]:
                        needed_kinds.add('appimage')
                        reason = f'missing tool for bundle ({fmt}): unsquashfs'
                        unsupported.append((rel, kind, mach, reason))
                        reason_counts[reason] += 1
                        st[4] += 1
                    else:
                        t_fast.append({
                            'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind,
                            'mach': mach, 'fmt': fmt, 'hash': h, 'index': idx_path, 'sub': sub,
                        })
                        st[2] += 1
                else:
                    reason = f'packaged bundle ({fmt}); skipped because DECOMPILE_BUNDLES=0'
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                    st[4] += 1

            elif kind in ('managed', 'mixed'):
                obf = unpackers.detect_dotnet_obfuscator(full_path)
                if obf:
                    obfuscated_dotnet.append((rel, obf))
                if deobfuscate:
                    if not tools['_deob'][0]:
                        needed_kinds.add('deobfuscate')
                    if obf == '.NET Reactor' and not tools['_nrs'][0]:
                        needed_kinds.add('netreactor')
                dotnet_ok, _ = tools['dotnet']
                mixed_too_big = kind == 'mixed' and max_ghidra_bytes > 0 and size > max_ghidra_bytes
                mixed_ghidra_ok = kind == 'mixed' and ghidra_ok('pe', mach) and not mixed_too_big
                ran_any = False
                if dotnet_ok:
                    t_fast.append({
                        'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind,
                        'mach': mach, 'fmt': fmt, 'hash': h, 'index': idx_path, 'sub': sub,
                        'ghidra_supported': mixed_ghidra_ok,
                        'obfuscator_hint': obf or '',
                    })
                    ran_any = True
                else:
                    needed_kinds.add('dotnet')
                    reason = 'missing .NET decompiler tool (ilspycmd/ikdasm/monodis)'
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                    if mixed_ghidra_ok:
                        # Native part still goes to Ghidra, unindexed because IL/C# step couldn't run
                        t_ghidra.append({'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind, 'hash': '-', 'index': idx_path, 'sub': sub})
                        ran_any = True

                if kind == 'mixed' and not ghidra_ok('pe', mach):
                    reason = f'no Ghidra processor for PE machine {mach}'
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                elif mixed_too_big and ghidra_ok('pe', mach):
                    reason = _ghidra_cap_reason(max_ghidra_mb)
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1

                if ran_any:
                    st[2] += 1
                else:
                    st[4] += 1

            elif kind in ('macho_fat', 'archive'):
                t_fast.append({
                    'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind,
                    'mach': mach, 'fmt': fmt, 'hash': h, 'index': idx_path, 'sub': sub,
                })
                st[2] += 1

            elif kind in ('jvm', 'android', 'wasm', 'pyc', 'lua'):
                t_ok, _ = tools[kind]
                if t_ok:
                    t_fast.append({
                        'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind,
                        'mach': mach, 'fmt': fmt, 'hash': h, 'index': idx_path, 'sub': sub,
                    })
                    st[2] += 1
                else:
                    needed_kinds.add(kind)
                    need_map = {
                        'jvm': 'jadx/vineflower/cfr',
                        'android': 'jadx',
                        'wasm': 'wasm-decompile/wasm2c/wasm-objdump',
                        'pyc': 'pycdc/decompyle3/uncompyle6',
                        'lua': 'unluac/luadec',
                    }
                    reason = f'missing tool for {kind} ({need_map[kind]})'
                    unsupported.append((rel, kind, mach, reason))
                    reason_counts[reason] += 1
                    st[4] += 1

            elif kind == 'asar':
                t_fast.append({
                    'size': size, 'src': src, 'out': out, 'rel': rel, 'kind': kind,
                    'mach': mach, 'fmt': fmt, 'hash': h, 'index': idx_path, 'sub': sub,
                })
                st[2] += 1

        target_plans.append({
            'src': src,
            'sub': sub,
            'out': out,
            'index': idx_path,
            'items': items,
            'duplicates': duplicates,
            'excluded': excluded,
            'unsupported': unsupported,
            'kind_stats': kind_stats,
        })
        all_fast_jobs.extend(t_fast)
        all_ghidra_jobs.extend(t_ghidra)

    return {
        'targets': target_plans,
        'fast_jobs': all_fast_jobs,
        'ghidra_jobs': all_ghidra_jobs,
        'reason_counts': reason_counts,
        'needed_kinds': needed_kinds,
        'obfuscated_dotnet': obfuscated_dotnet,
        'upx_packed': upx_packed,
        'deobfuscate': deobfuscate,
        'ghidra_dir': ghidra_dir,
        'ghidra_ver': ghidra_ver,
        'extensions': extensions,
        'tools': tools,
        'jobs': jobs,
        'maxmem': maxmem,
        'cpus': cpus,
        'max_ghidra_mb': max_ghidra_mb,
        'max_ghidra_bytes': max_ghidra_bytes,
        'skip_resource_dlls': skip_resource_dlls,
        'exclude_globs': exclude_globs,
        'supported_set': supported_set,
        'scanned_cache': scanned_cache,
    }


def format_pre_analysis(plan, dry_run=False, auto_install_plan=None, tools_dir=None):
    lines = []
    lines.append('=== Pre-Analysis ===')

    gdir = plan['ghidra_dir'] or '<not found>'
    gver = f" (Ghidra {plan['ghidra_ver']})" if plan['ghidra_ver'] else ''
    by_fmt = collections.Counter(fmt for fmt, _ in plan['supported_set'])
    if by_fmt:
        proc_str = ', '.join(f'{k.upper()}: {by_fmt[k]}' for k in sorted(by_fmt))
    else:
        proc_str = 'none loaded (processor check disabled)'
    ext_str = f" | Extensions: {', '.join(plan['extensions'])}" if plan['extensions'] else ''
    lines.append(f'Ghidra:  {gdir}{gver}')
    lines.append(f'Loaders: {proc_str}{ext_str}')

    jobs = plan['jobs']
    maxmem = plan['maxmem']
    cpus = plan['cpus']
    per_b = parse_mem_bytes(maxmem)
    budget_str = f' (up to {progress.format_bytes(jobs * per_b)} RAM)' if per_b else ''
    lines.append(f'Workers: JOBS={jobs} × {maxmem} heap{budget_str}, {cpus} CPUs/job')
    cap_lbl = 'unlimited' if plan.get('max_ghidra_bytes', 0) <= 0 else f"{_format_mb(plan.get('max_ghidra_mb', 50))} MB"
    gh_to = os.environ.get('GHIDRA_TIMEOUT', '5400')
    gh_to_lbl = 'unlimited' if gh_to == '0' else f'{gh_to}s'
    skip_res_lbl = 'on' if plan.get('skip_resource_dlls', True) else 'off'
    lines.append(f'Limits:  MAX_GHIDRA_MB={cap_lbl}, GHIDRA_TIMEOUT={gh_to_lbl}, SKIP_RESOURCE_DLLS={skip_res_lbl}')

    ram_warn = check_ram_warning(jobs, maxmem)
    if ram_warn:
        lines.append(f'  ⚠ {ram_warn}')

    if plan['ghidra_jobs'] and not shutil.which('javac'):
        lines.append('  ⚠ warning: javac (JDK) not found on PATH — Ghidra headless requires a full JDK (not JRE) to run DecompileAll.java')

    if plan.get('deobfuscate'):
        lines.append('  ⚠ Deobfuscation enabled (--deobfuscate): running .NET deobfuscator before decompilation. Use only on trusted binaries or in a sandbox.')

    tool_parts = [f'{k}={lbl}' for k, (_, lbl) in plan['tools'].items() if not k.startswith('_')]
    lines.append('Tools:   ' + ' | '.join(tool_parts))

    # Per-target breakdown
    for tp in plan['targets']:
        lines.append('')
        lines.append(f"Target: {tp['src']} ({len(tp['items'])} binaries found)")
        if not tp['items']:
            lines.append('  (no supported binaries found)')
            continue
        lines.append(f"  {'Kind':<11} {'Total':>5} {'Size':>10} {'Run':>5} {'Skip':>5} {'Unsup':>5}")
        lines.append('  ' + '-' * 46)
        for kind in sorted(tp['kind_stats']):
            tot, tot_b, run_n, skip_n, unsup_n = tp['kind_stats'][kind]
            lines.append(
                f"  {kind:<11} {tot:>5} {progress.format_bytes(tot_b):>10} {run_n:>5} {skip_n:>5} {unsup_n:>5}"
            )
        lines.append(
            f"  Totals: {len(tp['duplicates'])} duplicate, {len(tp['excluded'])} excluded, {len(tp['unsupported'])} unsupported"
        )

    if plan.get('obfuscated_dotnet') and not plan.get('deobfuscate'):
        obf_names = sorted({name for _, name in plan['obfuscated_dotnet']})
        lines.append('')
        lines.append(
            f"  ℹ {len(plan['obfuscated_dotnet'])} .NET assembly(ies) show obfuscation markers "
            f"({', '.join(obf_names)}) — re-run with --deobfuscate (in a sandbox) if decompiled output is garbled"
        )

    if plan.get('upx_packed'):
        lines.append('')
        if plan['tools']['_upx'][0]:
            lines.append(f"  ℹ {len(plan['upx_packed'])} UPX-packed native binary(ies) detected — temporary copies will be unpacked before Ghidra")
        else:
            lines.append(f"  ⚠ {len(plan['upx_packed'])} UPX-packed native binary(ies) detected, but 'upx' is not installed — Ghidra will see the UPX stub")

    if auto_install_plan:
        lines.append('')
        lines.append(f"Auto-install plan ({tools_dir or tool_installer.get_tools_dir()}):")
        for item in auto_install_plan:
            kinds_s = ', '.join(item['kinds'])
            if item['mode'] == 'auto':
                lines.append(f"  - [auto]   {item['tool']} (for {kinds_s}): {item['summary']}")
            else:
                lines.append(f"  - [manual] {item['tool']} (for {kinds_s}): {item['manual_hint']}")

    if plan['reason_counts']:
        lines.append('')
        lines.append('Skipped / Unsupported breakdown:')
        for reason, cnt in plan['reason_counts'].most_common():
            lines.append(f'  - {cnt}× {reason}')

    # Estimate work + outliers
    # Include mixed native parts and container sizes in initial Ghidra estimate
    est_ghidra_items = list(plan['ghidra_jobs'])
    for fj in plan['fast_jobs']:
        if fj['kind'] == 'mixed' and fj.get('ghidra_supported'):
            est_ghidra_items.append(fj)
        elif fj['kind'] in ('macho_fat', 'archive', 'bundle'):
            est_ghidra_items.append(fj)

    if est_ghidra_items:
        top_big = sorted(est_ghidra_items, key=lambda j: j['size'], reverse=True)[:5]
        lines.append('')
        lines.append('Largest Ghidra targets:')
        for j in top_big:
            lines.append(f"  - {j['rel']} ({progress.format_bytes(j['size'])}, {j['kind']})")

    fast_counts = collections.Counter(j['kind'] for j in plan['fast_jobs'])
    fast_est = progress.estimate_initial_fast_seconds(fast_counts)
    ghidra_sizes = [j['size'] for j in est_ghidra_items]
    g_lo, g_hi = progress.estimate_initial_ghidra_range(ghidra_sizes, jobs)

    lines.append('')
    est_parts = []
    if plan['fast_jobs']:
        est_parts.append(f"fast backends: {len(plan['fast_jobs'])} files (~{progress.format_duration(fast_est)})")
    if est_ghidra_items:
        total_g_bytes = sum(ghidra_sizes)
        est_parts.append(
            f"Ghidra: {len(est_ghidra_items)} targets ({progress.format_bytes(total_g_bytes)}) "
            f"across {jobs} workers (~{progress.format_duration(g_lo)} – {progress.format_duration(g_hi)})"
        )
    if est_parts:
        lines.append('Estimated time: ' + ' | '.join(est_parts))
    else:
        lines.append('Estimated time: nothing new to decompile')

    if dry_run:
        lines.append('')
        lines.append('(dry run — no files were written or decompiled)')

    return '\n'.join(lines)


# --- Execution Phases ---

def _resolve_stem_file(base_dir, rel):
    os.makedirs(base_dir, exist_ok=True)
    stems_file = os.path.join(base_dir, '.stems')
    base_stem = os.path.splitext(rel)[0]
    collide = False
    if os.path.isfile(stems_file):
        with open(stems_file, 'r', encoding='utf-8', errors='replace') as fh:
            for line in fh:
                parts = line.rstrip('\n').split('\t')
                if len(parts) >= 2 and parts[0] == base_stem and parts[1] != rel:
                    collide = True
                    break
    with open(stems_file, 'a', encoding='utf-8') as fh:
        fh.write(f'{base_stem}\t{rel}\n')
    return rel if collide else base_stem


def run_fast_phase(plan, ui):
    fast_jobs = plan['fast_jobs']
    extra_ghidra_jobs = []
    containers = []  # (hash, sub, rel, kind, out, index, [member_rels])
    fast_ok = 0
    fast_fail = 0
    runtime_unsup = collections.Counter()
    supported_set = plan['supported_set']
    max_ghidra_bytes = plan.get('max_ghidra_bytes', 0)
    max_ghidra_mb = plan.get('max_ghidra_mb', 50.0)
    skip_resource_dlls = plan.get('skip_resource_dlls', True)
    exclude_globs = plan.get('exclude_globs') if plan.get('exclude_globs') is not None else load_exclude_globs()

    if not fast_jobs:
        return extra_ghidra_jobs, containers, fast_ok, fast_fail, runtime_unsup

    total = len(fast_jobs)
    t0 = time.monotonic()

    def ghidra_ok(gfmt, mach):
        return (not supported_set) or ((gfmt, mach) in supported_set)

    for idx, job in enumerate(fast_jobs, 1):
        kind = job['kind']
        src = job['src']
        out = job['out']
        rel = job['rel']
        sub = job['sub']
        h = job['hash']
        idx_path = job['index']
        mach = job['mach']
        fmt = job['fmt']
        size = job['size']

        elapsed = time.monotonic() - t0
        eta = ((elapsed / (idx - 1)) * (total - (idx - 1))) if idx > 1 else None
        ui.update_bar('Fast backends', done=idx - 1, total=total, ok=fast_ok, fail=fast_fail, elapsed=elapsed, eta=eta, current_item=rel)

        jt0 = time.monotonic()
        if kind in ('managed', 'mixed'):
            dcmd = [os.path.join(SCRIPT_DIR, 'backends', 'dotnet.sh'), src, out, rel]
            if job.get('obfuscator_hint'):
                dcmd.append(job['obfuscator_hint'])
            proc = subprocess.run(dcmd, capture_output=True, text=True)
            dur = time.monotonic() - jt0
            mark = h
            if proc.returncode == 0:
                fast_ok += 1
                ui.log_line(f'  ✓ {rel} ({progress.format_bytes(size)}) — .NET in {progress.format_duration(dur)}')
            elif proc.returncode == 127:
                reason = 'missing .NET decompiler tool (ilspycmd/ikdasm/monodis)'
                with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                    fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                runtime_unsup[reason] += 1
                mark = '-'
            else:
                fast_fail += 1
                mark = '-'
                ui.log_line(f'  ✗ {rel} ({progress.format_bytes(size)}) — .NET failed (exit={proc.returncode})')

            if kind == 'mixed':
                if job.get('ghidra_supported'):
                    extra_ghidra_jobs.append({
                        'size': size, 'src': src, 'out': out, 'rel': rel,
                        'kind': kind, 'hash': mark, 'index': idx_path, 'sub': sub,
                    })
            elif mark != '-':
                append_hash_index(idx_path, h, sub, rel, kind)

        elif kind in ('macho_fat', 'archive'):
            exdir = os.path.join(out, 'extracted', rel)
            if os.path.exists(exdir):
                shutil.rmtree(exdir)
            if kind == 'macho_fat':
                members = unpackers.extract_fat_macho(os.path.join(src, rel), exdir)
            else:
                members = unpackers.extract_ar_archive(os.path.join(src, rel), exdir)
            dur = time.monotonic() - jt0

            if not members:
                reason = f'no extractable object members ({fmt})'
                with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                    fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                runtime_unsup[reason] += 1
                continue

            all_ok = True
            queued_mrels = []
            for mrel, mkind, mmach, _mfmt in members:
                msize = os.path.getsize(os.path.join(exdir, mrel))
                if max_ghidra_bytes > 0 and msize > max_ghidra_bytes:
                    reason = _ghidra_cap_reason(max_ghidra_mb)
                    with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                    runtime_unsup[reason] += 1
                    all_ok = False
                elif ghidra_ok(mkind, mmach):
                    full_mrel = f'{rel}/{mrel}'
                    extra_ghidra_jobs.append({
                        'size': msize, 'src': os.path.join(out, 'extracted'), 'out': out,
                        'rel': full_mrel, 'kind': mkind, 'hash': '-', 'index': idx_path, 'sub': sub,
                    })
                    queued_mrels.append(full_mrel)
                else:
                    reason = f'no Ghidra processor for {mkind.upper()} machine {mmach}'
                    with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                    runtime_unsup[reason] += 1
                    all_ok = False
            fast_ok += 1
            ui.log_line(f'  ✓ {rel} ({progress.format_bytes(size)}) — unpacked {len(members)} members in {progress.format_duration(dur)}')
            if all_ok and queued_mrels:
                containers.append((h, sub, rel, kind, out, idx_path, queued_mrels))

        elif kind == 'asar':
            asar_root = os.path.join(out, 'asar')
            stem = _resolve_stem_file(asar_root, rel)
            cnt = unpackers.extract_asar(os.path.join(src, rel), os.path.join(asar_root, stem))
            dur = time.monotonic() - jt0
            with open(os.path.join(asar_root, '_log.tsv'), 'a', encoding='utf-8') as fh:
                fh.write(f'{rel}\tasar\t{cnt} files\n')
            if cnt > 0:
                fast_ok += 1
                append_hash_index(idx_path, h, sub, rel, kind)
                ui.log_line(f'  ✓ {rel} ({progress.format_bytes(size)}) — extracted {cnt} files in {progress.format_duration(dur)}')
            else:
                fast_fail += 1
                ui.log_line(f'  ✗ {rel} — ASAR extraction produced 0 files')

        elif kind == 'bundle':
            exroot = os.path.join(out, 'extracted')
            exdir = os.path.join(exroot, rel)
            if os.path.exists(exdir):
                shutil.rmtree(exdir)
            cnt, status = unpackers.extract_bundle(os.path.join(src, rel), fmt, exdir)
            dur = time.monotonic() - jt0

            if status.startswith('missing_tool:'):
                tool_name = status.split(':', 1)[1]
                reason = f'missing tool for bundle ({fmt}): {tool_name}'
                with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                    fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                runtime_unsup[reason] += 1
                continue

            if status != 'ok' or cnt == 0:
                if os.path.exists(exdir):
                    shutil.rmtree(exdir)
                if fmt.startswith('APPIMAGE'):
                    reason = f'could not statically unpack AppImage ({fmt})'
                    with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                    runtime_unsup[reason] += 1
                    ui.log_line(f'  • {rel} ({progress.format_bytes(size)}) — {reason}')
                    continue
                if max_ghidra_bytes > 0 and size > max_ghidra_bytes:
                    reason = _ghidra_cap_reason(max_ghidra_mb)
                    with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                    runtime_unsup[reason] += 1
                    continue
                # False-positive signature or non-standard bundle: fall back to Ghidra on the binary itself
                gfmt = 'elf' if fmt.endswith('-ELF') else 'pe'
                if ghidra_ok(gfmt, mach):
                    extra_ghidra_jobs.append({
                        'size': size, 'src': src, 'out': out, 'rel': rel,
                        'kind': kind, 'hash': h, 'index': idx_path, 'sub': sub,
                    })
                    ui.log_line(f'  • {rel} ({progress.format_bytes(size)}) — no bundle payload ({fmt}), queued for Ghidra')
                else:
                    reason = f'no Ghidra processor for {gfmt.upper()} machine {mach}'
                    with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                    runtime_unsup[reason] += 1
                continue

            # Unpacked successfully: classify and decompile every embedded binary inside exdir!
            inner_items = list(classify.walk_and_classify(exdir))
            all_ok = True
            queued_mrels = []
            inner_decompiled = 0
            inner_excluded = 0
            for mkind, mmach, mfmt, msize, mrel in inner_items:
                full_mrel = f'{rel}/{mrel}'
                if is_excluded(f'{sub}/{full_mrel}', exclude_globs) or (
                    skip_resource_dlls and mkind == 'managed' and mrel.lower().endswith('.resources.dll')
                ):
                    with open(os.path.join(out, 'excluded.tsv'), 'a', encoding='utf-8') as fh:
                        fh.write(f'{full_mrel}\t{mkind}\n')
                    inner_excluded += 1
                    continue
                if mkind in ('native', 'elf', 'macho', 'coff'):
                    mgfmt = 'pe' if mkind == 'native' else mkind
                    if max_ghidra_bytes > 0 and msize > max_ghidra_bytes:
                        reason = _ghidra_cap_reason(max_ghidra_mb)
                        with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                            fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                        runtime_unsup[reason] += 1
                        all_ok = False
                    elif ghidra_ok(mgfmt, mmach):
                        extra_ghidra_jobs.append({
                            'size': msize, 'src': exroot, 'out': out, 'rel': full_mrel,
                            'kind': mkind, 'hash': '-', 'index': idx_path, 'sub': sub,
                        })
                        queued_mrels.append(full_mrel)
                    else:
                        reason = f'no Ghidra processor for {mgfmt.upper()} machine {mmach}'
                        with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                            fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                        runtime_unsup[reason] += 1
                        all_ok = False
                elif mkind in ('managed', 'mixed'):
                    inner_hint = unpackers.detect_dotnet_obfuscator(os.path.join(exroot, full_mrel)) or ''
                    dcmd = [os.path.join(SCRIPT_DIR, 'backends', 'dotnet.sh'), exroot, out, full_mrel]
                    if inner_hint:
                        dcmd.append(inner_hint)
                    proc = subprocess.run(dcmd, capture_output=True, text=True)
                    if proc.returncode == 0:
                        inner_decompiled += 1
                    elif proc.returncode == 127:
                        reason = 'missing .NET decompiler tool (ilspycmd/ikdasm/monodis)'
                        with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                            fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                        runtime_unsup[reason] += 1
                        all_ok = False
                    else:
                        all_ok = False
                    if mkind == 'mixed':
                        if max_ghidra_bytes > 0 and msize > max_ghidra_bytes:
                            reason = _ghidra_cap_reason(max_ghidra_mb)
                            with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                                fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                            runtime_unsup[reason] += 1
                            all_ok = False
                        elif ghidra_ok('pe', mmach):
                            extra_ghidra_jobs.append({
                                'size': msize, 'src': exroot, 'out': out, 'rel': full_mrel,
                                'kind': mkind, 'hash': '-', 'index': idx_path, 'sub': sub,
                            })
                            queued_mrels.append(full_mrel)
                        else:
                            reason = f'no Ghidra processor for PE machine {mmach}'
                            with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                                fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                            runtime_unsup[reason] += 1
                            all_ok = False
                elif mkind in ('jvm', 'android', 'wasm', 'pyc', 'lua'):
                    script_name = 'jvm.sh' if mkind in ('jvm', 'android') else f'{mkind}.sh'
                    cmd = [os.path.join(SCRIPT_DIR, 'backends', script_name), exroot, out, full_mrel]
                    if mkind in ('jvm', 'android'):
                        cmd.append(mkind)
                    elif mkind == 'pyc':
                        cmd.append(mfmt)
                    proc = subprocess.run(cmd, capture_output=True, text=True)
                    if proc.returncode == 0:
                        inner_decompiled += 1
                    elif proc.returncode == 127:
                        need = {'jvm': 'jadx/vineflower/cfr', 'android': 'jadx', 'wasm': 'wasm-decompile/wasm2c/wasm-objdump', 'pyc': 'pycdc/decompyle3/uncompyle6', 'lua': 'unluac/luadec'}[mkind]
                        reason = f'missing tool for {mkind} ({need})'
                        with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                            fh.write(f'{rel}:{mrel}\t{mkind}\t{mmach}\t{reason}\n')
                        runtime_unsup[reason] += 1
                        all_ok = False
                    else:
                        all_ok = False
                elif mkind == 'asar':
                    asar_root = os.path.join(out, 'asar')
                    stem = _resolve_stem_file(asar_root, full_mrel)
                    acnt = unpackers.extract_asar(os.path.join(exroot, full_mrel), os.path.join(asar_root, stem))
                    if acnt > 0:
                        inner_decompiled += 1
                    else:
                        all_ok = False

            fast_ok += 1
            excl_note = f', {inner_excluded} excluded' if inner_excluded else ''
            ui.log_line(
                f'  ✓ {rel} ({progress.format_bytes(size)}) — unpacked {fmt} '
                f'({cnt} files, {inner_decompiled} fast + {len(queued_mrels)} Ghidra{excl_note}) in {progress.format_duration(dur)}'
            )
            if all_ok:
                if queued_mrels:
                    containers.append((h, sub, rel, kind, out, idx_path, queued_mrels))
                else:
                    append_hash_index(idx_path, h, sub, rel, kind)

        elif kind in ('jvm', 'android', 'wasm', 'pyc', 'lua'):
            script_name = 'jvm.sh' if kind in ('jvm', 'android') else f'{kind}.sh'
            cmd = [os.path.join(SCRIPT_DIR, 'backends', script_name), src, out, rel]
            if kind in ('jvm', 'android'):
                cmd.append(kind)
            elif kind == 'pyc':
                cmd.append(fmt)
            proc = subprocess.run(cmd, capture_output=True, text=True)
            dur = time.monotonic() - jt0
            if proc.returncode == 0:
                fast_ok += 1
                append_hash_index(idx_path, h, sub, rel, kind)
                ui.log_line(f'  ✓ {rel} ({progress.format_bytes(size)}) — {kind} in {progress.format_duration(dur)}')
            elif proc.returncode == 127:
                need = {'jvm': 'jadx/vineflower/cfr', 'android': 'jadx', 'wasm': 'wasm-decompile/wasm2c/wasm-objdump', 'pyc': 'pycdc/decompyle3/uncompyle6', 'lua': 'unluac/luadec'}[kind]
                reason = f'missing tool for {kind} ({need})'
                with open(os.path.join(out, 'unsupported.tsv'), 'a', encoding='utf-8') as fh:
                    fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')
                runtime_unsup[reason] += 1
            else:
                fast_fail += 1
                ui.log_line(f'  ✗ {rel} ({progress.format_bytes(size)}) — {kind} failed (exit={proc.returncode})')

        elapsed = time.monotonic() - t0
        eta = ((elapsed / idx) * (total - idx)) if idx < total else 0.0
        ui.update_bar('Fast backends', done=idx, total=total, ok=fast_ok, fail=fast_fail, elapsed=elapsed, eta=eta)

    ui.finish()
    return extra_ghidra_jobs, containers, fast_ok, fast_fail, runtime_unsup


def _parse_ghidra_line(output):
    """Parse ghidra_job.sh output line -> (ok_bool, exit_code, fn_ok, fn_fail)."""
    m_exit = re.search(r'\texit=(\d+)', output)
    rc = int(m_exit.group(1)) if m_exit else 1
    m_sum = re.search(r'DECOMPILE_SUMMARY\t[^\t]+\tok=(\d+)\tfailed=(\d+)', output)
    if m_sum and rc == 0:
        return True, 0, int(m_sum.group(1)), int(m_sum.group(2))
    return False, rc, 0, 0


def run_ghidra_pool(ghidra_jobs, jobs, maxmem, ui):
    """Execute Ghidra jobs largest-first with live dual-metric bar, active workers, ETA, and clean Ctrl-C."""
    if not ghidra_jobs:
        return {'ok': 0, 'fail': 0, 'fn_ok': 0, 'fn_fail': 0, 'failed_items': [], 'interrupted': False}

    ordered = sorted(ghidra_jobs, key=lambda j: j['size'], reverse=True)
    total_files = len(ordered)
    total_bytes = sum(j['size'] for j in ordered)
    init_lo, init_hi = progress.estimate_initial_ghidra_range([j['size'] for j in ordered], jobs)
    eta_model = progress.EtaModel(jobs=jobs)

    lock = threading.Lock()
    stop_event = threading.Event()
    active_procs = {}   # job_idx -> Popen
    active_meta = {}    # job_idx -> (display_name, size, start_time)
    started_indices = set()
    done_count = 0
    done_bytes = 0
    ok_count = 0
    fail_count = 0
    fn_ok_total = 0
    fn_fail_total = 0
    failed_items = []
    t0 = time.monotonic()

    env = dict(os.environ)
    env['GHIDRA_HEADLESS_MAXMEM'] = maxmem

    def kill_active_children():
        with lock:
            procs = list(active_procs.values())
        for p in procs:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except OSError:
                try:
                    p.terminate()
                except OSError:
                    pass

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def handle_signal(signum, _frame):
        stop_event.set()
        kill_active_children()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    def current_eta():
        now = time.monotonic()
        with lock:
            rem_sizes = [ordered[i]['size'] for i in range(total_files) if i not in started_indices]
            act_jobs = [(sz, now - st) for _, sz, st in active_meta.values()]
        return eta_model.estimate_remaining(rem_sizes, act_jobs)

    def refresh_bar():
        now = time.monotonic()
        with lock:
            d_cnt = done_count
            d_bytes = done_bytes
            ok_c = ok_count
            fail_c = fail_count
            act_list = sorted(
                [(name, now - st) for name, _, st in active_meta.values()],
                key=lambda x: x[1],
                reverse=True,
            )
            rem_sizes = [ordered[i]['size'] for i in range(total_files) if i not in started_indices]
            act_jobs = [(sz, now - st) for _, sz, st in active_meta.values()]
        eta = eta_model.estimate_remaining(rem_sizes, act_jobs)
        eta_label = None
        if eta is None and d_cnt < total_files:
            eta_label = f'ETA ~{progress.format_duration(init_lo)}–{progress.format_duration(init_hi)} (calibrating)'
        ui.update_bar(
            'Ghidra',
            done=d_cnt,
            total=total_files,
            ok=ok_c,
            fail=fail_c,
            done_bytes=d_bytes,
            total_bytes=total_bytes,
            elapsed=now - t0,
            eta=eta,
            eta_label=eta_label,
            active=act_list,
        )

    def run_one(idx, job):
        if stop_event.is_set():
            return
        with lock:
            if stop_event.is_set():
                return
            started_indices.add(idx)
            active_meta[idx] = (os.path.basename(job['rel']), job['size'], time.monotonic())

        cmd = [
            os.path.join(SCRIPT_DIR, 'ghidra_job.sh'),
            job['src'], job['out'], job['rel'], job['kind'], job['hash'], job['index'],
        ]
        jt0 = time.monotonic()
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env, start_new_session=True,
        )
        with lock:
            active_procs[idx] = proc
        stdout, _stderr = proc.communicate()
        dur = time.monotonic() - jt0

        with lock:
            active_procs.pop(idx, None)
            active_meta.pop(idx, None)

        if stop_event.is_set():
            return

        ok, rc, f_ok, f_fail = _parse_ghidra_line(stdout)
        truncated = ok and '\ttruncated=true' in stdout
        eta_model.record(job['size'], dur)

        with lock:
            nonlocal done_count, done_bytes, ok_count, fail_count, fn_ok_total, fn_fail_total
            done_count += 1
            done_bytes += job['size']
            if ok:
                ok_count += 1
                fn_ok_total += f_ok
                fn_fail_total += f_fail
            else:
                fail_count += 1
                pname = re.sub(r'[/ .]', '_', job['rel'])
                failed_items.append((job['rel'], rc, os.path.join(job['out'], 'ghidra_logs', f'{pname}.log')))
            cur_done = done_count
            cur_bytes = done_bytes

        pct = (cur_bytes / total_bytes * 100.0) if total_bytes > 0 else 100.0
        eta_now = current_eta()
        eta_txt = f'ETA ~{progress.format_duration(eta_now)}' if eta_now is not None else 'calibrating'
        prefix = '' if ui.is_tty else f'[{cur_done}/{total_files} | {pct:.0f}% bytes | {eta_txt}] '
        if ok:
            trunc_note = ', partial/timeout' if truncated else ''
            ui.log_line(
                f"  {prefix}✓ {job['rel']} ({progress.format_bytes(job['size'])}) — "
                f"{f_ok} fns ({f_fail} failed{trunc_note}) in {progress.format_duration(dur)}"
            )
        else:
            pname = re.sub(r'[/ .]', '_', job['rel'])
            err_lbl = 'timeout (exit=124)' if rc == 124 else f'exit={rc}'
            ui.log_line(
                f"  {prefix}✗ {job['rel']} ({progress.format_bytes(job['size'])}) — "
                f"{err_lbl} in {progress.format_duration(dur)} (ghidra_logs/{pname}.log)"
            )

    ticker_stop = threading.Event()

    def ticker():
        while not ticker_stop.wait(0.5):
            if stop_event.is_set():
                break
            refresh_bar()

    t_thread = threading.Thread(target=ticker, daemon=True)
    if ui.is_tty:
        refresh_bar()
        t_thread.start()

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = [pool.submit(run_one, i, j) for i, j in enumerate(ordered)]
            for f in concurrent.futures.as_completed(futs):
                try:
                    f.result()
                except Exception as exc:
                    ui.log_line(f'  ✗ internal worker error: {exc}')
    finally:
        ticker_stop.set()
        if ui.is_tty:
            t_thread.join(timeout=1.0)
        ui.finish()
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    return {
        'ok': ok_count,
        'fail': fail_count,
        'fn_ok': fn_ok_total,
        'fn_fail': fn_fail_total,
        'failed_items': failed_items,
        'interrupted': stop_event.is_set(),
    }


def record_completed_containers(containers):
    for h, sub, rel, kind, out, idx_path, mrels in containers:
        res_file = os.path.join(out, 'ghidra_results.tsv')
        if not os.path.isfile(res_file):
            continue
        last_by_rel = {}
        with open(res_file, 'r', encoding='utf-8', errors='replace') as fh:
            for line in fh:
                parts = line.rstrip('\n').split('\t')
                if len(parts) >= 2:
                    last_by_rel[parts[1]] = line
        if all(
            '\texit=0\tDECOMPILE_SUMMARY' in last_by_rel.get(m, '')
            for m in mrels
        ):
            append_hash_index(idx_path, h, sub, rel, kind)


def format_summary(elapsed, fast_ok, fast_fail, ghidra_res, plan_targets, all_reasons, keep_projects):
    lines = ['']
    lines.append('=== Summary ===')
    if ghidra_res.get('interrupted'):
        lines.append('Status: Interrupted (completed work is saved in hash_index.tsv; re-run to resume)')
    lines.append(f'Elapsed:   {progress.format_duration(elapsed)}')

    total_ok = fast_ok + ghidra_res['ok']
    total_fail = fast_fail + ghidra_res['fail']
    total_dup = sum(len(tp['duplicates']) for tp in plan_targets)
    total_excl = sum(len(tp['excluded']) for tp in plan_targets)
    total_unsup = sum(all_reasons.values())
    lines.append(
        f'Results:   {total_ok} succeeded, {total_fail} failed, '
        f'{total_dup} duplicates, {total_excl} excluded, {total_unsup} unsupported'
    )
    if ghidra_res['ok'] or ghidra_res['fn_ok'] or ghidra_res['fn_fail']:
        lines.append(
            f"Ghidra:    {ghidra_res['ok']} binaries ok, {ghidra_res['fail']} failed | "
            f"{ghidra_res['fn_ok']:,} functions decompiled ({ghidra_res['fn_fail']:,} failed)"
        )

    if all_reasons:
        lines.append('Next steps (skipped / unsupported):')
        for reason, cnt in all_reasons.most_common():
            lines.append(f'  - {cnt}× {reason}')

    if ghidra_res['failed_items']:
        lines.append('Failed Ghidra binaries:')
        for rel, rc, logp in ghidra_res['failed_items'][:10]:
            lines.append(f'  - {rel} (exit={rc}, log: {logp})')
        if len(ghidra_res['failed_items']) > 10:
            lines.append(f"  ... and {len(ghidra_res['failed_items']) - 10} more (see ghidra_results.tsv)")

    for tp in plan_targets:
        out_dir = tp['out']
        if os.path.isdir(out_dir):
            tot_b = dir_disk_usage(out_dir)
            proj_b = dir_disk_usage(os.path.join(out_dir, 'ghidra_projects'))
            extra = ''
            if keep_projects and proj_b > 0:
                extra = f' (ghidra_projects/: {progress.format_bytes(proj_b)}; set KEEP_GHIDRA_PROJECTS=0 to omit)'
            lines.append(f'Output:    {out_dir} ({progress.format_bytes(tot_b)}){extra}')

    return '\n'.join(lines)


def run_saved_queue(queue_path, jobs, maxmem, ui):
    t0 = time.monotonic()
    ghidra_jobs = []
    with open(queue_path, 'r', encoding='utf-8', errors='replace') as fh:
        for line in fh:
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 7:
                continue
            size_s, src, out, rel, kind, h, idx_path = parts[:7]
            ghidra_jobs.append({
                'size': int(size_s), 'src': src, 'out': out, 'rel': rel,
                'kind': kind, 'hash': h, 'index': idx_path, 'sub': os.path.basename(src),
            })

    lo, hi = progress.estimate_initial_ghidra_range([j['size'] for j in ghidra_jobs], jobs)
    total_b = sum(j['size'] for j in ghidra_jobs)
    print(f'=== Ghidra Queue ({queue_path}) ===')
    print(f'Queued: {len(ghidra_jobs)} binaries ({progress.format_bytes(total_b)}) across JOBS={jobs} × {maxmem}')
    if ghidra_jobs:
        print(f'Estimated time: ~{progress.format_duration(lo)} – {progress.format_duration(hi)}')
    sys.stdout.flush()

    ghidra_res = run_ghidra_pool(ghidra_jobs, jobs, maxmem, ui)
    keep_projects = os.environ.get('KEEP_GHIDRA_PROJECTS', '1') != '0'
    print(format_summary(time.monotonic() - t0, 0, 0, ghidra_res, [], collections.Counter(), keep_projects))
    return 130 if ghidra_res.get('interrupted') else 0


def prepare_upx_jobs(ghidra_jobs, ui):
    """Unpack any UPX-flagged Ghidra jobs into <out>/unpacked/<rel> without modifying originals."""
    for job in ghidra_jobs:
        if not job.get('upx'):
            continue
        src_path = os.path.join(job['src'], job['rel'])
        unpacked_root = os.path.join(job['out'], 'unpacked')
        dest_path = os.path.join(unpacked_root, job['rel'])
        ok, status = unpackers.unpack_upx(src_path, dest_path)
        if ok:
            job['src'] = unpacked_root
            job['size'] = os.path.getsize(dest_path)
            ui.log_line(f"  ✓ {job['rel']} — unpacked UPX copy ({progress.format_bytes(job['size'])}) for Ghidra")
        elif status == 'failed':
            ui.log_line(f"  • {job['rel']} — UPX unpack failed; passing original binary to Ghidra")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='decompile_many.sh',
        description='Classify and decompile binary trees into mirrored <target>/decompiled/ directories.',
    )
    ap.add_argument('targets', nargs='*', help='Target directory(ies) to decompile')
    ap.add_argument('--dry-run', '--plan', dest='dry_run', action='store_true',
                    help='Run pre-analysis and print plan + time estimates without writing files or running decompilers')
    ap.add_argument('--no-progress', action='store_true', help='Disable interactive ANSI progress bars')
    ap.add_argument('--auto-install-tools', action='store_true',
                    help='Download/install missing optional backends into user-space tools dir (default: off)')
    ap.add_argument('--deobfuscate', action='store_true',
                    help='Run opt-in .NET deobfuscator pre-pass (de4dot/custom) before decompiling (default: off)')
    ap.add_argument('--max-ghidra-mb', type=float, default=None,
                    help='Skip native binaries larger than N MB for Ghidra (default: 50 or MAX_GHIDRA_MB env; 0 = unlimited)')
    ap.add_argument('--no-excludes', action='store_true',
                    help='Disable default exclude.txt runtime/system library filters (or set USE_EXCLUDES=0)')
    ap.add_argument('--exclude-file', action='append', default=[], metavar='FILE',
                    help='Additional glob exclusion file(s) to apply alongside exclude.txt (or set EXCLUDE_FILE)')
    ap.add_argument('--run-queue', metavar='QUEUE_FILE', help='Run a previously saved GHIDRA_QUEUE_OUT file')
    args = ap.parse_args(argv)

    # Prepend managed user-space tools bin/ to PATH so previously auto-installed tools are found automatically
    tools_dir = tool_installer.get_tools_dir()
    tools_bin = tool_installer.get_bin_dir(tools_dir)
    cur_path = os.environ.get('PATH', '')
    if tools_bin not in cur_path.split(os.pathsep):
        os.environ['PATH'] = f'{tools_bin}{os.pathsep}{cur_path}' if cur_path else tools_bin

    auto_install = args.auto_install_tools or os.environ.get('AUTO_INSTALL_TOOLS', '0') == '1'
    deobfuscate = args.deobfuscate or os.environ.get('DEOBFUSCATE', '0') == '1'
    unpack_upx = os.environ.get('UNPACK_UPX', '1') != '0'
    max_ghidra_mb = args.max_ghidra_mb if args.max_ghidra_mb is not None else float(os.environ.get('MAX_GHIDRA_MB', '50'))
    skip_resource_dlls = os.environ.get('SKIP_RESOURCE_DLLS', '1') != '0'
    use_excludes = (not args.no_excludes) and os.environ.get('USE_EXCLUDES', '1') != '0'
    exclude_files = list(args.exclude_file)
    if os.environ.get('EXCLUDE_FILE'):
        exclude_files.append(os.environ['EXCLUDE_FILE'])
    for ef in exclude_files:
        if not os.path.isfile(ef):
            print(f'error: exclude file not found: {ef}', file=sys.stderr)
            return 1
    if deobfuscate:
        os.environ['DEOBFUSCATE'] = '1'

    jobs = int(os.environ.get('JOBS', '5'))
    maxmem = os.environ.get('GHIDRA_HEADLESS_MAXMEM', '7G')
    cpus = os.environ.get('GHIDRA_CPUS', '4')
    no_prog = args.no_progress or os.environ.get('NO_PROGRESS', '0') == '1'
    ui = progress.ProgressUI(stream=sys.stderr, is_tty=(False if no_prog else None))

    if args.run_queue:
        if not os.path.isfile(args.run_queue):
            print(f'error: queue file not found: {args.run_queue}', file=sys.stderr)
            return 1
        return run_saved_queue(args.run_queue, jobs, maxmem, ui)

    if not args.targets:
        ap.print_usage(sys.stderr)
        return 1

    for t in args.targets:
        if not os.path.isdir(t):
            print(f'error: not a directory: {t}', file=sys.stderr)
            return 1

    t0 = time.monotonic()
    ghidra_dir = resolve_ghidra_dir()
    ghidra_ver = read_ghidra_version(ghidra_dir)
    extensions = list_ghidra_extensions(ghidra_dir)
    extra_dirs = [os.environ['GHIDRA_OPINION_DIR']] if os.environ.get('GHIDRA_OPINION_DIR') else []
    supported_set = set()
    if ghidra_dir:
        for fmt, m in ghidra_machines.collect_machines(ghidra_dir, extra_dirs):
            supported_set.add((fmt, hex(m)))
    if not supported_set:
        print(f"warning: no processor list found under {ghidra_dir or '<unset>'}; unsupported processors will not be skipped", file=sys.stderr)

    tools = detect_tools()
    plan = build_plan(
        args.targets, supported_set, tools, jobs, maxmem, cpus, ghidra_dir, ghidra_ver, extensions, ui,
        deobfuscate=deobfuscate, unpack_upx=unpack_upx,
        max_ghidra_mb=max_ghidra_mb, skip_resource_dlls=skip_resource_dlls,
        use_excludes=use_excludes, exclude_files=exclude_files,
    )

    install_plan = tool_installer.plan_missing_tools(plan['needed_kinds'], tools) if auto_install else []

    if args.dry_run:
        print(format_pre_analysis(plan, dry_run=True, auto_install_plan=install_plan, tools_dir=tools_dir))
        sys.stdout.flush()
        return 0

    # On-demand tool installation (only when explicitly enabled via --auto-install-tools / AUTO_INSTALL_TOOLS=1)
    if auto_install and install_plan:
        print(f'=== Auto-Installing Missing Tools ({tools_dir}) ===')
        installed_any = False
        for item in install_plan:
            if item['mode'] == 'auto':
                ok, msg = tool_installer.install_tool(item['tool'], tools_dir)
                mark = '✓' if ok else '✗'
                print(f'  {mark} {item["tool"]}: {msg}')
                if ok:
                    installed_any = True
            else:
                print(f'  • {item["tool"]} (manual): {item["manual_hint"]}')
        sys.stdout.flush()
        if installed_any:
            tools = detect_tools()
            plan = build_plan(
                args.targets, supported_set, tools, jobs, maxmem, cpus, ghidra_dir, ghidra_ver, extensions, ui,
                deobfuscate=deobfuscate, unpack_upx=unpack_upx,
                max_ghidra_mb=max_ghidra_mb, skip_resource_dlls=skip_resource_dlls,
                use_excludes=use_excludes, exclude_files=exclude_files,
                pre_scanned=plan['scanned_cache'],
            )

    print(format_pre_analysis(plan, dry_run=False))
    sys.stdout.flush()

    # Write inventory & initial TSV reports for every target
    for tp in plan['targets']:
        out = tp['out']
        os.makedirs(out, exist_ok=True)
        os.makedirs(os.path.dirname(tp['index']), exist_ok=True)
        if not os.path.exists(tp['index']):
            open(tp['index'], 'a', encoding='utf-8').close()

        with open(os.path.join(out, 'inventory.tsv'), 'w', encoding='utf-8') as fh:
            for kind, mach, fmt, size, rel in tp['items']:
                fh.write(f'{kind}\t{mach}\t{fmt}\t{size}\t{rel}\n')
        with open(os.path.join(out, 'duplicates.tsv'), 'w', encoding='utf-8') as fh:
            for rel, kind, psub, prel in tp['duplicates']:
                fh.write(f'{rel}\t{kind}\t{psub}\t{prel}\n')
        with open(os.path.join(out, 'excluded.tsv'), 'w', encoding='utf-8') as fh:
            for rel, kind in tp['excluded']:
                fh.write(f'{rel}\t{kind}\n')
        with open(os.path.join(out, 'unsupported.tsv'), 'w', encoding='utf-8') as fh:
            for rel, kind, mach, reason in tp['unsupported']:
                fh.write(f'{rel}\t{kind}\t{mach}\t{reason}\n')

    # Phase 2: Fast backends, UPX unpacking, & container unpacking
    prepare_upx_jobs(plan['ghidra_jobs'], ui)
    extra_ghidra, containers, fast_ok, fast_fail, runtime_unsup = run_fast_phase(plan, ui)
    all_ghidra = plan['ghidra_jobs'] + extra_ghidra
    all_reasons = collections.Counter(plan['reason_counts'])
    all_reasons.update(runtime_unsup)

    # Queue-only mode
    queue_out = os.environ.get('GHIDRA_QUEUE_OUT', '').strip()
    if queue_out:
        os.makedirs(os.path.dirname(os.path.abspath(queue_out)), exist_ok=True)
        with open(queue_out, 'a', encoding='utf-8') as fh:
            for j in all_ghidra:
                fh.write(f"{j['size']}\t{j['src']}\t{j['out']}\t{j['rel']}\t{j['kind']}\t{j['hash']}\t{j['index']}\n")
        print(f'\nQueued {len(all_ghidra)} Ghidra binaries to {queue_out}')
        keep_projects = os.environ.get('KEEP_GHIDRA_PROJECTS', '1') != '0'
        print(format_summary(time.monotonic() - t0, fast_ok, fast_fail, {'ok': 0, 'fail': 0, 'fn_ok': 0, 'fn_fail': 0, 'failed_items': [], 'interrupted': False}, plan['targets'], all_reasons, keep_projects))
        return 0

    # Phase 3: Parallel Ghidra execution
    ghidra_res = run_ghidra_pool(all_ghidra, jobs, maxmem, ui)
    if not ghidra_res.get('interrupted'):
        record_completed_containers(containers)

    # Phase 4: End-of-run summary
    keep_projects = os.environ.get('KEEP_GHIDRA_PROJECTS', '1') != '0'
    print(format_summary(time.monotonic() - t0, fast_ok, fast_fail, ghidra_res, plan['targets'], all_reasons, keep_projects))
    return 130 if ghidra_res.get('interrupted') else 0


if __name__ == '__main__':
    sys.exit(main())
