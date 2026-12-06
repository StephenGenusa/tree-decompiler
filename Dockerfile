# syntax=docker/dockerfile:1
# Offline / --network=none-friendly container for tree-decompiler.
# All optional backends are pre-installed and SHA-256-verified at image build time so
# runtime execution works completely offline with:
#   docker run --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges \
#     --user "$(id -u):$(id -g)" \
#     -v /path/to/ghidra_12.2_PUBLIC:/opt/ghidra:ro -e GHIDRA_INSTALL_DIR=/opt/ghidra \
#     -v /path/to/TargetApp:/work/TargetApp \
#     tree-decompiler /work/TargetApp

FROM eclipse-temurin:25-jdk-noble AS jdk25

FROM ubuntu:24.04 AS pycdc-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates cmake g++ ninja-build python3 && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY tool_installer.py /src/tool_installer.py
RUN python3 -c "import tool_installer; ok, msg = tool_installer.install_pycdc('/out'); print(ok, msg); assert ok, msg"

FROM mcr.microsoft.com/dotnet/sdk:10.0-noble AS dotnet-builder
WORKDIR /src
COPY tools/asmresolver-clean/ tools/asmresolver-clean/
RUN dotnet publish tools/asmresolver-clean/asmresolver-clean.csproj -c Release -o /out/opt/asmresolver-clean && \
    dotnet tool install --tool-path /out/bin ilspycmd --version 11.2.0.10050

FROM mcr.microsoft.com/dotnet/runtime:10.0-noble

ENV DEBIAN_FRONTEND=noninteractive \
    JAVA_HOME=/opt/java/openjdk \
    TREE_DECOMPILER_TOOLS_DIR=/opt/tree-decompiler-tools \
    HOME=/tmp \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    PATH="/opt/tree-decompiler-tools/bin:/opt/java/openjdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

COPY --from=jdk25 /opt/java/openjdk /opt/java/openjdk
RUN javac -version

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      coreutils \
      findutils \
      innoextract \
      mono-devel \
      p7zip-full \
      python3 \
      python3-venv \
      squashfs-tools \
      unzip \
      xz-utils && \
    rm -rf /var/lib/apt/lists/*

# Copy built .NET tools (ilspycmd + asmresolver-clean) and pycdc (Decompyle++)
COPY --from=dotnet-builder /out/bin/ /opt/tree-decompiler-tools/bin/
COPY --from=dotnet-builder /out/opt/asmresolver-clean/ /opt/tree-decompiler-tools/opt/asmresolver-clean/
COPY --from=pycdc-builder /out/opt/pycdc/ /opt/tree-decompiler-tools/opt/pycdc/
RUN printf '#!/bin/bash\nexec dotnet /opt/tree-decompiler-tools/opt/asmresolver-clean/asmresolver-clean.dll "$@"\n' \
      > /opt/tree-decompiler-tools/bin/asmresolver-clean && \
    chmod +x /opt/tree-decompiler-tools/bin/asmresolver-clean && \
    ln -sf /opt/tree-decompiler-tools/opt/pycdc/pycdc /opt/tree-decompiler-tools/bin/pycdc && \
    ln -sf /opt/tree-decompiler-tools/opt/pycdc/pycdas /opt/tree-decompiler-tools/bin/pycdas

# Copy tree-decompiler source
WORKDIR /opt/tree-decompiler
COPY . /opt/tree-decompiler/

# Pre-install pinned, SHA-256-verified user-space backends at build time (no runtime network needed).
# Platform-specific tools (e.g. de4dotEx on arm64) are skipped gracefully if no pinned asset exists for that arch.
RUN python3 -c "import tool_installer; \
    tdir = tool_installer.get_tools_dir(); \
    required = ('jadx', 'unluac', 'pyc'); \
    optional = ('wabt', 'upx', 'de4dotEx', 'netreactorslayer'); \
    [print(t, tool_installer.install_tool(t, tdir)) for t in required + optional]; \
    import os; \
    [exit(f'missing required tool {t}') for t in ('jadx', 'unluac', 'pycdc') if not os.path.exists(os.path.join(tdir, 'bin', t))]" && \
    chmod -R a+rX /opt/tree-decompiler /opt/tree-decompiler-tools && \
    useradd --create-home --shell /bin/bash decompiler

USER decompiler
WORKDIR /work

ENTRYPOINT ["/opt/tree-decompiler/decompile_many.sh"]
