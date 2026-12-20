#!/usr/bin/env bash
# TurboFlash dedicated executable build script (Git Bash / MSYS2 / Cygwin / WSL).
#
# Builds the PyInstaller one-folder Windows app:
#   dist/TurboFlash/TurboFlash.exe  (+ dist/TurboFlash/_internal)
#
# Usage:
#   bash build.sh [--skip-tests] [--smoke-test] [--python PATH]
#
# Notes:
# - Must run on Windows with a Windows Python interpreter; PyInstaller cannot
#   cross-compile a Windows .exe from Linux/macOS.
# - Uses .venv/Scripts/python.exe when present, otherwise python/python3 from PATH.
# - For the full release pipeline (portable ZIP, Inno Setup installer, signing,
#   SHA256SUMS) use packaging/build.ps1 instead.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

SKIP_TESTS=0
SMOKE_TEST=0
PYTHON_ARG=""

usage() {
    cat <<'EOF'
Usage: bash build.sh [options]

Builds dist/TurboFlash/TurboFlash.exe with PyInstaller.

Options:
  --skip-tests       Do not run pytest before building
  --smoke-test       Run the packaged TurboFlash.exe --smoke-test after building
  --python PATH      Python interpreter to use (default: .venv or python/python3)
  -h, --help         Show this help

For portable ZIP/installer/signing/checksums use packaging/build.ps1.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-tests) SKIP_TESTS=1 ;;
        --smoke-test) SMOKE_TEST=1 ;;
        --python)
            shift
            if [ "$#" -eq 0 ] || [ -z "${1:-}" ]; then
                echo "error: --python requires a path" >&2
                exit 2
            fi
            PYTHON_ARG="$1"
            ;;
        --python=*)
            PYTHON_ARG="${1#*=}"
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# Convert a local (POSIX) path to a Windows path when a translation tool exists.
winpath() {
    local p="$1"
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -w "$p"
    elif command -v wslpath >/dev/null 2>&1; then
        wslpath -w "$p"
    else
        printf '%s' "$p"
    fi
}

# Resolve the Python interpreter.
PY=""
if [ -n "$PYTHON_ARG" ]; then
    PY="$PYTHON_ARG"
elif [ -x "$ROOT/.venv/Scripts/python.exe" ]; then
    PY="$ROOT/.venv/Scripts/python.exe"
elif [ -x "$ROOT/.venv/bin/python" ]; then
    PY="$ROOT/.venv/bin/python"
elif command -v python >/dev/null 2>&1; then
    PY="$(command -v python)"
elif command -v python3 >/dev/null 2>&1; then
    PY="$(command -v python3)"
else
    echo "error: Python interpreter not found. Create .venv and install '.[dev]' first." >&2
    exit 1
fi

if ! command -v "$PY" >/dev/null 2>&1 && [ ! -x "$PY" ]; then
    echo "error: Python interpreter is not executable: $PY" >&2
    exit 1
fi

PY_OS="$("$PY" -c 'import os; print(os.name)' 2>/dev/null | tr -d '\r' || true)"
if [ "$PY_OS" != "nt" ]; then
    echo "error: PyInstaller must use a Windows Python to build TurboFlash.exe (detected os.name='${PY_OS:-unknown}')." >&2
    echo "       Run this script from Git Bash/MSYS2 on Windows, or run packaging/build.ps1 in PowerShell." >&2
    exit 1
fi

if ! "$PY" -m PyInstaller --version >/dev/null 2>&1; then
    echo "error: PyInstaller is not installed for $PY" >&2
    echo "       Install build tools with: $PY -m pip install -e \".[dev]\"" >&2
    exit 1
fi

SRC_WIN="$(winpath "$ROOT/src")"
VERSION="$("$PY" -c "import sys; sys.path.insert(0, r'$SRC_WIN'); import turboflash; print(turboflash.__version__)" | tr -d '\r')"
if [ -z "$VERSION" ]; then
    echo "error: could not determine TurboFlash version" >&2
    exit 1
fi

echo "Building TurboFlash $VERSION executable with $PY"
echo "Repository: $ROOT"

if [ "$SKIP_TESTS" = "0" ]; then
    echo "Running test suite..."
    QT_QPA_PLATFORM=offscreen "$PY" -m pytest -q
fi

if [ ! -f "$ROOT/assets/turboflash.ico" ] || [ ! -f "$ROOT/assets/turboflash.png" ]; then
    echo "Generating icon assets..."
    "$PY" "$(winpath "$ROOT/scripts/build_icon.py")"
fi

remove_path() {
    local p="$1"
    [ -e "$p" ] || return 0
    rm -rf "$p" 2>/dev/null && return 0
    sleep 0.25
    rm -rf "$p" 2>/dev/null && return 0
    return 1
}

clear_dir_contents() {
    local p="$1"
    [ -d "$p" ] || return 0
    find "$p" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null
}

mkdir -p "$ROOT/dist" "$ROOT/build"

# Clean only the one-folder app/build outputs so other dist artifacts survive.
# If Windows refuses to delete the output directory itself (Explorer/indexer/
# antivirus handle), clear its contents and build via a staging folder instead.
PY_DIST="$ROOT/dist"
PY_WORK="$ROOT/build"
STAGED_APP=""
STAGING_WORK=""
if [ -e "$ROOT/dist/TurboFlash" ] && ! remove_path "$ROOT/dist/TurboFlash"; then
    if ! clear_dir_contents "$ROOT/dist/TurboFlash"; then
        echo "error: could not clean dist/TurboFlash. Close TurboFlash and any Explorer/terminal window using that folder, then retry." >&2
        exit 1
    fi
    PY_DIST="$ROOT/build/.staging-dist-$$"
    rm -rf "$PY_DIST" 2>/dev/null || true
    mkdir -p "$PY_DIST"
    STAGED_APP="$PY_DIST/TurboFlash"
    echo "Note: dist/TurboFlash is locked by another process; using a staging folder and mirroring files."
fi
if [ -e "$ROOT/build/TurboFlash" ] && ! remove_path "$ROOT/build/TurboFlash"; then
    STAGING_WORK="$ROOT/build/.staging-work-$$"
    rm -rf "$STAGING_WORK" 2>/dev/null || true
    mkdir -p "$STAGING_WORK"
    PY_WORK="$STAGING_WORK"
    echo "Note: build/TurboFlash is locked; using a staging PyInstaller work folder."
fi

echo "Running PyInstaller..."
"$PY" -m PyInstaller --noconfirm --clean \
    --distpath "$(winpath "$PY_DIST")" \
    --workpath "$(winpath "$PY_WORK")" \
    "$(winpath "$ROOT/packaging/TurboFlash.spec")"

if [ -n "$STAGED_APP" ]; then
    if [ ! -f "$STAGED_APP/TurboFlash.exe" ]; then
        echo "error: expected staged executable missing: $STAGED_APP/TurboFlash.exe" >&2
        exit 1
    fi
    cp -a "$STAGED_APP/." "$ROOT/dist/TurboFlash/"
    rm -rf "$PY_DIST" 2>/dev/null || true
fi
if [ -n "$STAGING_WORK" ]; then
    rm -rf "$STAGING_WORK" 2>/dev/null || true
fi

EXE="$ROOT/dist/TurboFlash/TurboFlash.exe"
if [ ! -f "$EXE" ]; then
    echo "error: expected executable missing: $EXE" >&2
    exit 1
fi

echo ""
echo "Built executable: $EXE"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$EXE"
fi

if [ "$SMOKE_TEST" = "1" ]; then
    echo "Running packaged smoke test..."
    ( cd "$ROOT/dist/TurboFlash" && QT_QPA_PLATFORM=offscreen ./TurboFlash.exe --smoke-test )
    echo "Smoke test passed."
fi

echo ""
echo "One-folder app: $ROOT/dist/TurboFlash"
echo "For portable ZIP/installer/signing/checksums: powershell -ExecutionPolicy Bypass -File packaging/build.ps1"
