# tree-decompiler

![Python 3](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Bash](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Ghidra 12+](https://img.shields.io/badge/Ghidra-12.x-E32B2B)
![Zero Python Deps](https://img.shields.io/badge/python%20deps-stdlib%20only-2ea44f)
![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)
![CI](https://github.com/StephenGenusa/tree-decompiler/actions/workflows/ci.yml/badge.svg)

**Point it at a directory. Get a mirrored `decompiled/` source tree ready to explore.**

`tree-decompiler` recursively scans a directory, identifies binaries strictly by their **file headers and signatures** (never by filename extension), deduplicates by SHA-256, and dispatches each binary to the right decompiler—producing a clean, mirrored `<target>/decompiled/` directory layout suitable as a starting point for reverse engineering, auditing, or porting projects.

---

## Table of Contents

- [Architecture & Pipeline](#architecture--pipeline)
- [Supported Binary Formats](#supported-binary-formats)
- [Example Mirrored Output](#example-mirrored-output)
- [Installation](#installation)
- [Docker (Offline `--network=none` Sandbox)](#docker-offline---networknone-sandbox)
- [Usage](#usage)
- [Deduplication, Failure & Retry Semantics](#deduplication-failure--retry-semantics)
- [Configuration Reference](#configuration-reference)
- [Standalone Tools & Ghidra Scripts](#standalone-tools--ghidra-scripts)
- [Extending with a New Backend](#extending-with-a-new-backend)
- [Running Tests](#running-tests)

---

## Architecture & Pipeline

Every binary is classified by header bytes, checked against `exclude.txt` and `hash_index.tsv`, and routed to either a fast specialized backend, a pure-Python container unpacker, or a parallel Ghidra headless queue pre-filtered against the processors your Ghidra installation actually supports.

```mermaid
flowchart LR
    Target["Target Directory"] --> Classify["classify.py (header & signature scan)"]
    Classify --> Filter["exclude.txt & SHA-256 hash_index.tsv"]

    Filter -->|Excluded| Excl["excluded.tsv"]
    Filter -->|Seen before| Dup["duplicates.tsv"]
    Filter -->|New binary| Dispatch{"Dispatch by kind"}

    Dispatch -->|"native, elf, macho, coff"| ProcCheck{"ghidra_machines.py (processor supported?)"}
    Dispatch -->|"macho_fat, archive (.a/.lib)"| Unpack["unpackers.py (pure Python)"]
    Unpack --> ProcCheck

    ProcCheck -->|Yes| GhidraQ["Parallel Ghidra Headless Queue (DecompileAll.java)"]
    GhidraQ --> OutGhidra["decompiled/ghidra/"]
    ProcCheck -->|No| Unsup["unsupported.tsv (retried on re-run)"]

    Dispatch -->|"managed, mixed (.NET)"| Dotnet["backends/dotnet.sh (ilspycmd -> ikdasm/monodis)"]
    Dotnet --> OutDotnet["decompiled/csharp/ or il/"]
    Dispatch -->|"mixed (native part)"| ProcCheck

    Dispatch -->|"jvm, android"| Jvm["backends/jvm.sh (jadx -> vineflower -> cfr)"]
    Jvm --> OutJava["decompiled/java/"]

    Dispatch -->|"wasm, pyc, lua"| Fast["backends/{wasm,pyc,lua}.sh"]
    Fast --> OutFast["decompiled/{wasm,python,lua}/"]

    Dispatch -->|"asar"| Asar["unpackers.py asar"]
    Asar --> OutAsar["decompiled/asar/"]

    Dispatch -->|"bundle (PyInstaller, .NET Single-File, AppImage, NSIS, Inno, Node SEA)"| Bundle{"DECOMPILE_BUNDLES=1? (default)"}
    Bundle -->|No| Unsup
    Bundle -->|Yes| UnpackBundle["unpackers.py bundle (pure Python + 7z / innoextract / unsquashfs)"]
    UnpackBundle -->|"Embedded pieces"| Dispatch
    UnpackBundle -->|"False positive (no payload)"| ProcCheck

    Dotnet -.->|"exit 127 (tool missing)"| Unsup
    Jvm -.->|"exit 127 (tool missing)"| Unsup
    Fast -.->|"exit 127 (tool missing)"| Unsup
```

---

## Supported Binary Formats

| Format | Kind | Detection | Backend / Tool Chain | Output under `<target>/decompiled/` |
|---|---|---|---|---|
| **Windows PE** (`.exe`, `.dll`, `.sys`) | `native` | `MZ` + `PE\0\0` | Ghidra headless | `ghidra/<relpath>.c` + `.functions.tsv` |
| **Linux / Embedded ELF** | `elf` | `\x7fELF` | Ghidra headless | `ghidra/<relpath>.c` + `.functions.tsv` |
| **macOS / iOS Mach-O** (32/64 LE/BE) | `macho` | Mach-O magics | Ghidra headless | `ghidra/<relpath>.c` + `.functions.tsv` |
| **Universal / Fat Mach-O** (32/64) | `macho_fat` | `0xCAFEBABE`/`F` (disambiguated from `.class`) | Pure-Python slice unpacker → Ghidra | `ghidra/<relpath>/<name>.<arch>.c` |
| **Windows COFF Objects** (`.obj`) | `coff` | COFF machine + section validation | Ghidra headless | `ghidra/<relpath>.c` + `.functions.tsv` |
| **Static Libraries** (`.a`, `.lib`) | `archive` | `!<arch>\n` containing ELF/COFF/Mach-O (ignores `.deb`) | Pure-Python GNU/BSD `ar` unpacker → Ghidra | `ghidra/<relpath>/<member>.c` |
| **Managed .NET** (ILONLY & ReadyToRun) | `managed` | CLR header (`ILONLY` or `RTR\0`) | `ilspycmd` (C# project) → `ikdasm` → `monodis` → `ilspycmd -il` | `csharp/<stem>/` or `il/<stem>.il` |
| **Mixed-mode .NET** | `mixed` | CLR header without `ILONLY` | .NET backend **and** Ghidra headless | `csharp/` (or `il/`) + `ghidra/` |
| **Java Bytecode** (`.class`, `.jar`, `.war`, `.ear`) | `jvm` | `0xCAFEBABE` v45+ or ZIP w/ `.class` | `jadx` → `vineflower` → `cfr` | `java/<stem>/` |
| **Android** (`.dex`, `.odex`, `.apk`) | `android` | `dex\n`/`dey\n` or ZIP w/ `AndroidManifest.xml`/`.dex` | `jadx` | `java/<stem>/` |
| **WebAssembly** (`.wasm`) | `wasm` | `\x00asm` | `wasm-decompile` → `wasm2c` → `wasm-objdump` | `wasm/<stem>.dcmp` (or `.c`/`.wat`) |
| **Python Bytecode** (`.pyc`) | `pyc` | Version magic + `\r\n` + marshal `TYPE_CODE` | `pycdc` (Decompyle++, all versions) → `uncompyle6` / `decompyle3` rescue on ≤ 3.8 | `python/<stem>.py` |
| **Lua Bytecode** (`.luac`) | `lua` | `\x1bLua` (5.x) | `unluac` (or `UNLUAC_JAR`) → `luadec` | `lua/<stem>.lua` |
| **Electron Archives** (`.asar`) | `asar` | Chromium pickle + JSON `{"files":...}` | Pure-Python extractor (with path-traversal guard) | `asar/<stem>/` |
| **Packaged Native Bundles** | `bundle` | PyInstaller, .NET Single-File, AppImage (`AI\x01`/`AI\x02`), NSIS, Inno Setup, Node SEA | Unpacked (pure Python for .NET/PyInstaller/SEA; `unsquashfs -o` statically for AppImage; `7z` for NSIS; `innoextract` for Inno) → every embedded piece decompiled (`DECOMPILE_BUNDLES=1` default) | `extracted/<relpath>/` + mirrored `csharp/`, `python/`, `ghidra/`, etc. |

**Design notes:**
- **Symlinks are always skipped** so scanning an extracted Linux rootfs never follows absolute symlinks onto your host filesystem.
- **General archives** (`.zip`, `.tar.gz`, `.deb`) without Java/Android bytecode or object members are ignored—extract installers/archives before running.
- **ReadyToRun .NET assemblies** (whose headers look mixed-mode and scramble the PE machine field on Linux/macOS, e.g., `0x7ABD`) are recognized via their `RTR\0` signature and routed to the .NET backend instead of failing in Ghidra.

---

## Example Mirrored Output

Given an input folder `MyApp/`:

```text
MyApp/
├── bin/
│   ├── service           (ELF64 x86_64)
│   └── universal         (Fat Mach-O: x86_64 + arm64)
├── lib/
│   ├── Core.dll          (Managed .NET)
│   ├── libutil.a         (ar archive: a.o, b.o)
│   └── plugin.jar        (Java JAR)
├── resources/
│   └── app.asar          (Electron archive)
└── web/
    └── calc.wasm         (WebAssembly)
```

Running `decompile_many.sh MyApp` creates `MyApp/decompiled/` mirroring the input structure:

```text
MyApp/decompiled/
├── inventory.tsv         # kind, machine, format, size, relpath
├── hash_index.tsv        # sha256, folder, relpath, kind (completed only)
├── duplicates.tsv        # skipped: already indexed or duplicate copy
├── excluded.tsv          # skipped: matched exclude.txt
├── unsupported.tsv       # missing Ghidra processor, missing tool, or skipped bundle
├── ghidra/
│   ├── bin/
│   │   ├── service.c
│   │   ├── service.functions.tsv
│   │   └── universal/
│   │       ├── universal.x86_64.c
│   │       └── universal.arm64.c
│   └── lib/libutil.a/
│       ├── a.o.c
│       └── b.o.c
├── csharp/lib/Core/      # decompiled C# project (.cs + .csproj)
├── java/lib/plugin/      # decompiled Java source tree
├── asar/resources/app/   # extracted Electron app files
├── wasm/web/calc.dcmp    # decompiled WebAssembly
├── ghidra_logs/          # one log per binary (extension-safe, no collisions)
├── ghidra_projects/      # Ghidra projects (omit with KEEP_GHIDRA_PROJECTS=0)
└── ghidra_results.tsv    # exit codes & function counts
```

---

## Installation

### 1. Clone `tree-decompiler`

```bash
git clone https://github.com/StephenGenusa/tree-decompiler.git
cd tree-decompiler
```

Optionally add it to your `PATH` (or symlink `decompile_many.sh` into `~/.local/bin/`):

```bash
ln -s "$PWD/decompile_many.sh" ~/.local/bin/tree-decompiler
```

### 2. Core requirements

- **Linux or macOS** with `bash`, `python3` (3.8+, stdlib only—no `pip install` required), GNU `coreutils` & `findutils`.
- **Ghidra** (tested with Ghidra 12.2) + its required JDK for native PE, ELF, Mach-O, and COFF binaries.
  - Set `GHIDRA_INSTALL_DIR=/path/to/ghidra_12.x_PUBLIC`, or put `analyzeHeadless` on `PATH` (auto-detection also checks `~/Projects/ghidra_*_PUBLIC` and `/opt/ghidra*`).
  - Any third-party SLEIGH processor extensions installed in `<ghidra>/Ghidra/Extensions/` are discovered automatically by `ghidra_machines.py`.

### 3. Optional per-format backends

Install only the backends you need. Missing tools never break a run—files needing them are logged in `unsupported.tsv` and automatically retried if you install the tool later.

| Format | Install example |
|---|---|
| **.NET (C# / IL)** | `dotnet tool install -g ilspycmd` (C# + IL), or `sudo apt install mono-devel` (`monodis`) / `ikdasm` |
| **Java / Android** | Install [`jadx`](https://github.com/skylot/jadx) (handles `.apk`, `.dex`, `.jar`, `.class`), or [`vineflower`](https://github.com/Vineflower/vineflower) / [`cfr`](https://www.benf.org/other/cfr/) |
| **WebAssembly** | `sudo apt install wabt` (`wasm-decompile`, `wasm2c`, `wasm-objdump`) |
| **Python `.pyc`** | Install [`pycdc`](https://github.com/zrax/pycdc) (recommended for Python 3.9+), or `pip install decompyle3 uncompyle6` |
| **Lua `.luac`** | Install [`unluac`](https://sourceforge.net/projects/unluac/) (`unluac` wrapper or `UNLUAC_JAR=/path/to/unluac.jar`), or `luadec` |
| **NSIS / Inno Setup / AppImage / UPX** | `sudo apt install p7zip-full innoextract squashfs-tools upx-ucl` (`7z` / `innoextract` / `unsquashfs` / `upx`) |
| **.NET Deobfuscation *(opt-in)*** | `de4dotEx` (`GDATAAdvancedAnalytics/de4dotEx` v3.12.0 — includes ConfuserEx & safe default disabling dynamic execution), `NETReactorSlayer.CLI` (for `.NET Reactor`), `tools/asmresolver-clean` (pure-static `AsmResolver.DotNet 6.1.0` normalizer), or custom `DOTNET_DEOBFUSCATOR` |
| **Electron `.asar` / Fat Mach-O / `.a` / `.lib` / `.NET Single-File` / `PyInstaller` / `Node SEA`** | Built-in pure Python (`unpackers.py`) — **no external tools needed** |

> **Tip — on-demand user-space tool installer (off by default):** Pass `--auto-install-tools` (or `AUTO_INSTALL_TOOLS=1`) to automatically download and install only the missing user-space backends actually needed for your target folder (`jadx v1.5.7`, `wabt 1.0.42`, `upx v5.3.1`, `unluac 2023_12_24`, `de4dotEx v3.12.0`, `NETReactorSlayer v6.4.0.0`, `ilspycmd 11.2.0.10050`, pinned `pycdc` when `cmake` + C++ compiler are present + `uncompyle6==3.9.3`/`decompyle3==3.9.3` fallbacks) into `~/.local/share/tree-decompiler/`. All archive/JAR downloads are locked to explicit official release URLs with **hardcoded SHA-256 verification**; never invokes `sudo`—system-only packages print exact install commands. Preview what would be installed without touching disk via `--dry-run --auto-install-tools`.

---

## Docker (Offline `--network=none` Sandbox)

A multi-stage [Dockerfile](Dockerfile) pre-installs JDK 25 (for Ghidra 12.2 + `jadx`/`unluac`), the `.NET 10` runtime (`ilspycmd`, `asmresolver-clean`), `7z`, `innoextract`, `unsquashfs`, `monodis`, and all SHA-256-verified user-space backends (`jadx`, `wabt`, `upx`, `unluac`, `de4dotEx`, `NETReactorSlayer.CLI`, `pycdc`, `uncompyle6`/`decompyle3`) at **build time** (keeping C++/.NET build tools out of the final runtime image) so runtime runs completely offline.

### 1. Build once (network used during build only)

```bash
docker build -t tree-decompiler .
```

### 2. Run completely offline (`--network=none`)

Environment variables (`-e ...`) go **before** the image name `tree-decompiler`; CLI flags (`--dry-run`, `--deobfuscate`, `--no-progress`, target paths) go **after** it:

```bash
docker run --rm -it --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --user "$(id -u):$(id -g)" \
  -e JOBS=2 -e KEEP_GHIDRA_PROJECTS=0 \
  -v ~/Projects/ghidra_12.2_PUBLIC:/opt/ghidra:ro \
  -v /path/to/MyApp:/work/MyApp \
  tree-decompiler --deobfuscate /work/MyApp
```

### 3. Hardened mode with read-only originals (recommended for untrusted binaries)

Pre-create `decompiled/` and stack a read-only mount for the source tree with a read-write mount for `decompiled/` only—outputs still land in `/path/to/MyApp/decompiled/`, while Docker enforces that original files cannot be modified:

```bash
mkdir -p /path/to/MyApp/decompiled
docker run --rm -it --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --user "$(id -u):$(id -g)" \
  -e JOBS=2 -e KEEP_GHIDRA_PROJECTS=0 \
  -v ~/Projects/ghidra_12.2_PUBLIC:/opt/ghidra:ro \
  -v /path/to/MyApp:/work/MyApp:ro \
  -v /path/to/MyApp/decompiled:/work/MyApp/decompiled:rw \
  tree-decompiler --deobfuscate /work/MyApp
```

**Notes & tips:**
- **Output location & ownership:** `-v /path/to/MyApp:/work/MyApp` maps `/work/MyApp/decompiled/` inside the container directly to `/path/to/MyApp/decompiled/` on your host, and `--user "$(id -u):$(id -g)"` ensures generated files are owned by your user (not `root`). `--rm` removes only the container's internal ephemeral filesystem when finished.
- **Live progress bar (`-it`):** Include `-it` (or `-t`) to allocate a TTY so you get the live pinned progress bar, active-worker timers, and clean `Ctrl-C` handling. Omit `-t` (e.g., in CI/cron/piped logs) and `tree-decompiler` automatically switches to clean plain log lines.
- **Flags & env vars:** Pass any `decompile_many.sh` CLI flags (`--dry-run`, `--deobfuscate`, `--max-ghidra-mb 0`, `--no-excludes`, `--exclude-file /work/my_exclude.txt`, `--no-progress`, multiple targets) **after** `tree-decompiler`, and any env vars (`-e JOBS=2`, `-e MAX_GHIDRA_MB=100`, `-e GHIDRA_TIMEOUT=1800`, `-e DOTNET_MODE=both`, `-e DEOBFUSCATOR_TOOL=asmresolver`, `-e DECOMPILE_BUNDLES=0`) **before** `tree-decompiler`.

---

## Usage

### Preview first with `--dry-run` (Pre-Analysis Dashboard)

Before committing to a long run, inspect what will be decompiled, which optional tools are present/missing, your RAM budget, the largest native outliers, and an initial runtime estimate—without writing any files:

```bash
./decompile_many.sh --dry-run /path/to/MyApp
```

### Basic run

```bash
./decompile_many.sh /path/to/MyApp
```

During execution, `tree-decompiler` displays:
- A **Pre-Analysis** breakdown (Ghidra version & extensions, tool readiness, RAM warning if `JOBS × MAXMEM` exceeds host RAM, per-format counts/sizes, largest Ghidra targets, and initial makespan ETA range)
- Live **progress bars** (with active-worker elapsed timers and a two-term startup + byte-rate calibrated ETA for Ghidra's largest-first queue; degrades cleanly to plain lines when piped or with `--no-progress`)
- Clean **`Ctrl-C` handling** (terminates active Ghidra process groups cleanly while preserving completed work in `hash_index.tsv`)
- An **actionable Summary** (wall-clock time, functions decompiled, disk footprint, and grouped hints for any missing tools or unsupported architectures)

Pass multiple directories in one command:

```bash
./decompile_many.sh ~/Targets/AppA ~/Targets/AppB
```

### Lower memory & save disk space

Default settings run up to `5` parallel Ghidra jobs × `7G` heap and keep `.gpr`/`.rep` projects. On smaller machines or when you only want the decompiled source files:

```bash
JOBS=2 GHIDRA_HEADLESS_MAXMEM=4G KEEP_GHIDRA_PROJECTS=0 ./decompile_many.sh /path/to/MyApp
```

### Choose .NET output format

```bash
# Default: C# project via ilspycmd, falling back to IL if ilspycmd is absent
DOTNET_MODE=auto ./decompile_many.sh /path/to/DotNetApp

# Generate both C# projects AND raw IL
DOTNET_MODE=both ./decompile_many.sh /path/to/DotNetApp

# Raw IL only
DOTNET_MODE=il ./decompile_many.sh /path/to/DotNetApp
```

### Two-phase runs (fast backends now, Ghidra later)

Run classification, unpacking, and fast decompilers immediately while saving native binaries to a queue file:

```bash
GHIDRA_QUEUE_OUT=/tmp/ghidra_queue.tsv ./decompile_many.sh /path/to/MyApp
# Later (e.g. overnight):
JOBS=4 ./ghidra_queue.sh /tmp/ghidra_queue.tsv
```

### Shared deduplication across multiple folders

Avoid re-decompiling identical shared libraries across multiple product drops:

```bash
HASH_INDEX=~/DecompileCache/global_hash_index.tsv ./decompile_many.sh ~/Drop1 ~/Drop2
```

### Opt-in `.NET` deobfuscation & automatic UPX unpacking

- **UPX-packed native binaries** (PE/ELF/Mach-O) are detected statically; if `upx` is installed, temporary unpacked copies are written under `decompiled/unpacked/` and passed to Ghidra without modifying originals (disable with `UNPACK_UPX=0`).
- **Obfuscated `.NET` DLLs** (ConfuserEx, Dotfuscator, SmartAssembly, Babel, .NET Reactor, etc.) are flagged with a static hint in Pre-Analysis. To run a `.NET` deobfuscation pre-pass before `ilspycmd`, pass `--deobfuscate` (automatically routes `.NET Reactor` → `NETReactorSlayer.CLI`, `ConfuserEx`/general → `de4dotEx` → `de4dot-cex` → `de4dot` → `asmresolver-clean`, or force one tool via `DEOBFUSCATOR_TOOL`):

```bash
# Off by default — use only on trusted binaries or inside a sandbox
./decompile_many.sh --deobfuscate /path/to/ObfuscatedApp

# Pure-static modern .NET 6-10 identifier normalizer (zero target code execution)
DEOBFUSCATOR_TOOL=asmresolver ./decompile_many.sh --deobfuscate /path/to/ModernNetApp
```

### Auto-installing missing optional tools (off by default)

```bash
# Preview what would be installed for this folder (no network or disk writes)
./decompile_many.sh --dry-run --auto-install-tools /path/to/MyApp

# Install missing user-space backends into ~/.local/share/tree-decompiler and run
./decompile_many.sh --auto-install-tools /path/to/MyApp
```

### Skipping packaged native bundles

By default (`DECOMPILE_BUNDLES=1`), PyInstaller, .NET Single-File, NSIS, Inno Setup, and Node SEA binaries are unpacked into `extracted/<relpath>/` and every embedded binary inside is decompiled by its appropriate backend (false-positive markers fall back to Ghidra). To skip bundles instead:

```bash
DECOMPILE_BUNDLES=0 ./decompile_many.sh /path/to/MyApp
```

---

## Deduplication, Failure & Retry Semantics

`hash_index.tsv` is the source of truth for completed work. A binary is only recorded after **every required step for it succeeds** (for example, both `.NET` and `Ghidra` for a mixed-mode assembly, or every slice/member of a Fat Mach-O or `.a` archive).

```mermaid
flowchart TD
    Start["Binary discovered"] --> HashCheck{"SHA-256 in hash_index.tsv?"}
    HashCheck -->|Yes| Skip["Log to duplicates.tsv (skip)"]
    HashCheck -->|No| Run["Run backend(s) / Ghidra"]

    Run --> Missing{"Missing processor, tool (exit 127), or skipped bundle?"}
    Missing -->|Yes| LogUnsup["Log to unsupported.tsv"]
    LogUnsup --> NotIndexed["NOT added to hash_index.tsv (auto-retried next run)"]

    Missing -->|No| Ok{"All steps succeeded? (Ghidra: exit=0 + DECOMPILE_SUMMARY)"}
    Ok -->|No| LogFail["Log error in backend _log.tsv / ghidra_results.tsv"]
    LogFail --> NotIndexed
    Ok -->|Yes| Record["Append SHA-256 to hash_index.tsv"]
```

- **Re-running a folder** is safe and idempotent: finished binaries are skipped, while failed or previously unsupported binaries are automatically retried.
- **Force re-run of one binary:** delete its line from `<target>/decompiled/hash_index.tsv`.
- **Start fresh:** delete `<target>/decompiled/`.

---

## Configuration Reference

| Environment Variable | Default | Description |
|---|---|---|
| `JOBS` | `5` | Number of parallel Ghidra headless processes |
| `GHIDRA_HEADLESS_MAXMEM` | `7G` | Max JVM heap per Ghidra job (`6G` when invoking `ghidra_one.sh` directly) |
| `GHIDRA_CPUS` | `4` | `-max-cpu` passed to each `analyzeHeadless` invocation |
| `GHIDRA_TIMEOUT` | `5400` | Hard per-binary wall-clock timeout in seconds (90m; `timeout --kill-after=30`; set `0` to disable) |
| `GHIDRA_ANALYSIS_TIMEOUT` | `1500` | `-analysisTimeoutPerFile` cap in seconds (25m) for Ghidra auto-analysis |
| `GHIDRA_DECOMPILE_TIMEOUT` | `3300` | Graceful total decompile budget in seconds (55m) inside `DecompileAll.java` (flushes partial `.c` cleanly with 10m headroom before `GHIDRA_TIMEOUT`; `0` disables) |
| `MAX_GHIDRA_MB` | `50` | Skip native binaries larger than N MB for Ghidra (override via `--max-ghidra-mb N`; set `0` for unlimited) |
| `SKIP_RESOURCE_DLLS` | `1` | Skip zero-code `.NET` localization satellite assemblies (`*.resources.dll`) into `excluded.tsv` (set `0` to include) |
| `USE_EXCLUDES` | `1` | Apply built-in `exclude.txt` runtime/system filters (set `0` or pass `--no-excludes` to include everything) |
| `EXCLUDE_FILE` | unset | Path to an extra glob exclusion file (or pass `--exclude-file <path>`, repeatable) |
| `GHIDRA_INSTALL_DIR` | auto-detected | Path to Ghidra installation root |
| `GHIDRA_OPINION_DIR` | unset | Extra directory searched recursively for `*.opinion` files |
| `GHIDRA_QUEUE_OUT` | unset | Append Ghidra jobs to this TSV queue file instead of running them immediately |
| `KEEP_GHIDRA_PROJECTS` | `1` | Set `0` to delete `.gpr`/`.rep` after a binary decompiles cleanly |
| `HASH_INDEX` | `<target>/decompiled/hash_index.tsv` | Override for a shared cross-target SHA-256 index |
| `DOTNET_MODE` | `auto` | `auto` (C# → IL fallback), `csharp`, `il`, or `both` |
| `DECOMPILE_BUNDLES` | `1` | Unpack and decompile embedded pieces of PyInstaller/.NET Single-File/NSIS/Inno/Node SEA bundles (set `0` to skip) |
| `UNPACK_UPX` | `1` | Unpack UPX-packed native binaries into temporary copies before Ghidra when `upx` is installed (set `0` to disable) |
| `DEOBFUSCATE` | `0` | Set `1` (or pass `--deobfuscate`) to run `.NET` deobfuscation pre-pass before decompiling (off by default for safety) |
| `DEOBFUSCATOR_TOOL` | `auto` | Force a specific `.NET` cleaner: `auto`, `de4dotEx`, `netreactorslayer`, `de4dot-cex`, `de4dot`, or `asmresolver` |
| `DOTNET_DEOBFUSCATOR` | unset | Custom `.NET` deobfuscator command template, e.g. `mytool -i {in} -o {out}` |
| `AUTO_INSTALL_TOOLS` | `0` | Set `1` (or pass `--auto-install-tools`) to lazily install missing user-space tools into `TREE_DECOMPILER_TOOLS_DIR` |
| `TREE_DECOMPILER_TOOLS_DIR` | `~/.local/share/tree-decompiler` | Self-contained directory for auto-installed user-space tools and shims |
| `NO_PROGRESS` | `0` | Set `1` (or pass `--no-progress`) to disable interactive ANSI progress bars |
| `UNLUAC_JAR` | unset | Path to `unluac.jar` for Lua bytecode when `unluac` is not on `PATH` |

`exclude.txt` contains case-insensitive shell globs matched against `<folder-name>/<relpath>` (including files unpacked from bundles). Default rules skip `.NET` BCL/WPF/WinForms (`*/System.*.dll`, `*/Microsoft.*.dll`, `*/mscorlib.dll`, etc.), `.NET` CoreCLR & MSVC/UCRT runtimes (`*/coreclr.dll`, `*/vcruntime140*.dll`, `*/api-ms-win-*.dll`, etc.), bundled Python/Tcl/Tk and common C/C++ OS libs (`*/libpython*.so*`, `*/libstdc++*.so*`, `*/libLLVM*.so*`, etc.), and giant embedded browser/JS/media/ICU runtimes (`*/libcef.*`, `*/v8.dll`, `*/avcodec*`, `*/Qt*WebEngineCore.*`, `*/libicu*`), plus Wine OS system directories (`*/drive_c/windows/system32/*`, `*/lib/wine/*`, etc., while keeping `drive_c/users/*` and `Program Files/*` intact), with optional commented presets for `*/drive_c/windows/*` and OpenSSL. Pass `--no-excludes` to disable defaults or `--exclude-file <path>` to add custom patterns without editing `exclude.txt`.

---

## Standalone Tools & Ghidra Scripts

Each component can also be run on its own:

```bash
# 1. Print inventory TSV without decompiling anything
python3 ./classify.py /path/to/MyApp

# 2. List every ELF, PE, Mach-O, and COFF machine ID your Ghidra install supports
python3 ./ghidra_machines.py /path/to/ghidra_12.2_PUBLIC

# 3. Unpack a Fat Mach-O, ar archive, or Electron .asar directly
python3 ./unpackers.py fat  /path/to/universal  /tmp/slices
python3 ./unpackers.py ar   /path/to/libfoo.a   /tmp/objs
python3 ./unpackers.py asar /path/to/app.asar   /tmp/app_src

# 4. Decompile a single native binary with Ghidra
./ghidra_one.sh /path/to/MyApp /path/to/MyApp/decompiled bin/service
```

| File | Purpose |
|---|---|
| `decompile_many.sh` | CLI entry point (`--dry-run`, `--no-progress`) delegating to `runner.py` |
| `runner.py` | Orchestrator: pre-analysis dashboard, auto-installer, fast backends, parallel Ghidra pool, signal cleanup, and summary |
| `tool_installer.py` | Opt-in user-space on-demand installer for missing optional backends (SHA-256 verified, no silent `sudo`) |
| `progress.py` | Stdlib-only TTY/non-TTY progress UI and two-term (startup + byte-rate) LPT ETA estimator |
| `classify.py` | Header/signature binary classifier |
| `unpackers.py` | Pure-Python unpackers (Fat Mach-O, `ar`, `.asar`, `.NET Single-File`, `PyInstaller`, `Node SEA`, NSIS/Inno, UPX) |
| `ghidra_machines.py` | Parses Ghidra `Processors/` & `Extensions/` `.opinion` loader constraints |
| `ghidra_one.sh` / `ghidra_job.sh` / `ghidra_queue.sh` | Single-binary and queued Ghidra headless runners |
| `backends/{dotnet,deobfuscate_dotnet,jvm,wasm,pyc,lua}.sh` | Modular per-format decompiler & smart-routed `.NET` deobfuscation backends |
| `tools/asmresolver-clean/` | Pure-static `.NET` 6–10 identifier/metadata cleaner built on `AsmResolver.DotNet 6.1.0` |
| `ghidra_scripts/DecompileAll.java` | Ghidra post-script exporting `<program>.c` and `<program>.functions.tsv` |
| `ghidra_scripts/SeedFunctions.java` | Manual Ghidra helper to create/name functions reached only through vtables (TSV: `hex_addr\tname\tA|T`) |

---

## Extending with a New Backend

Adding support for another binary format takes three small steps:

1. **Detect it in `classify.py`:** Add a header/signature helper returning `(kind, machine_or_dash, format_label)`.
2. **Add `backends/<kind>.sh`:** Accept `<src_root> <out_root> <relpath>` and follow the exit-code contract:
   - `0` — decompiled successfully (write output under `<out_root>/<subdir>/` and append to `_log.tsv`)
   - `127` — required external tool not installed (orchestrator logs to `unsupported.tsv` for future retry)
   - `1` — tool ran and failed
3. **Wire it into `decompile_many.sh`** (add a `case "$kind"` branch) and add unit + integration tests under `tests/`.

---

## Running Tests

```bash
# Shell syntax checks
bash -n decompile_many.sh ghidra_one.sh ghidra_job.sh ghidra_queue.sh backends/*.sh

# Unit + end-to-end pipeline suite
pytest -v
```

The test suite generates minimal synthetic binaries for every supported format and runs isolated stand-in tools to verify:
- Header classification and disambiguation (`0xCAFEBABE` Fat Mach-O vs. Java `.class`, `ar` static libraries vs. `.deb` packages, `.pyc` vs. CRLF text, COFF vs. random bytes, ReadyToRun `.NET`, and packaged bundles)
- Pure-Python container extraction (Fat Mach-O 32/64, GNU `//` and BSD `#1/` `ar` long names, duplicate members, and path-traversal guards)
- Ghidra `.opinion` parsing (ELF, PE, Mach-O dotted `cputype.cpusubtype`, and signed 16-bit COFF machine IDs)
- Every backend's fallback order, stem-collision handling, and exit-`127` missing-tool behavior
- Full pipeline idempotency, retry after installing missing tools, `DECOMPILE_BUNDLES=1`, and `KEEP_GHIDRA_PROJECTS=0`
