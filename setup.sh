#!/usr/bin/env bash
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd -- "$project"
tools_dir="$project/.tools"
rea_version=6.10.1
ghidra_release=Ghidra_12.2_build
ghidra_archive=ghidra_12.2_PUBLIC_20261016.zip
ghidra_sha=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
jdk_release=jdk-25.0.5.1%2B2
jdk_archive=OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz
jdk_sha=760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0
jadx_archive=jadx-headless-mcp-0.7.1-all.jar
jadx_sha=6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$tools_dir/ghidra_12.2_PUBLIC}"
export JAVA_HOME="${JAVA_HOME:-$tools_dir/jdk-25}"
export REA_ANALYSIS_PROVIDER=ghidra
export PIP_DISABLE_PIP_VERSION_CHECK=1
export PIP_CACHE_DIR="$tools_dir/pip-cache"
export npm_config_cache="$tools_dir/npm-cache"

case "${1:-}" in
    ''|--local|--rea-plan|--check|--php|--android) ;;
    *) printf 'Usage: %s [--local|--check|--rea-plan|--php|--android]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p -- "$tools_dir/downloads"

find_node() {
    local candidate version major minor patch
    for candidate in "${REA_NODE:-}" "$tools_dir/node/bin/node" \
        "${CODEX_PRIMARY_RUNTIME_NODE:-}" /usr/lib/chatgpt/resources/cua_node/bin/node \
        "$(command -v node || true)"; do
        [[ -n "$candidate" && -x "$candidate" ]] || continue
        version=$("$candidate" --version) || continue
        IFS=. read -r major minor patch <<< "${version#v}"
        if (( (major == 22 && (minor > 23 || (minor == 23 && patch >= 4))) ||
              (major == 24 && (minor > 22 || (minor == 22 && patch >= 1))) ||
              (major == 26 && (minor > 12 || (minor == 12 && patch >= 1))) || major > 26 )); then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

codex_bin=${OCTETVELLUM_CODEX_BIN:-${REVERSAI_CODEX_BIN:-$(command -v codex || true)}}
if [[ -z "$codex_bin" && -x /usr/lib/chatgpt/resources/codex ]]; then
    codex_bin=/usr/lib/chatgpt/resources/codex
fi
rea_entry="$tools_dir/node_modules/rea-agents/scripts/rea.mjs"

rea_command() {
    local node_bin
    node_bin=$(find_node) || { printf 'Compatible Node.js missing. Set REA_NODE to Node 24.22.1+ in the Node 24 line.\n' >&2; return 1; }
    [[ -r "$rea_entry" ]] || { printf 'REA is missing. Run ./setup.sh first.\n' >&2; return 1; }
    "$node_bin" "$rea_entry" "$@"
}

case "${1:-}" in
    --php)
        semgrep_environment="$tools_dir/semgrep-venv"
        [[ -x "$semgrep_environment/bin/python" ]] || python3 -m venv "$semgrep_environment"
        "$semgrep_environment/bin/python" -m pip --retries 0 --timeout 20 install 'semgrep==1.187.0'
        SEMGREP_SETTINGS_FILE="$tools_dir/semgrep-settings.yml" SEMGREP_LOG_FILE="$tools_dir/semgrep.log" \
            SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
            "$semgrep_environment/bin/semgrep" --version
        exit
        ;;
    --check)
        printf 'Project: %s\nArchitecture: %s\n' "$project" "$(uname -m)"
        command -v x86_64-w64-mingw32-gcc || true
        [[ ! -x "$JAVA_HOME/bin/javac" ]] || "$JAVA_HOME/bin/javac" -version
        [[ ! -r "$GHIDRA_INSTALL_DIR/Ghidra/application.properties" ]] || \
            grep '^application.version=' "$GHIDRA_INSTALL_DIR/Ghidra/application.properties"
        if [[ -n "$codex_bin" ]]; then
            "$codex_bin" --version
            "$codex_bin" login status
        fi
        rea_command doctor --provider ghidra --json
        exit
        ;;
    --rea-plan)
        rea_command setup --client codex --skill=false --dry-run --json
        exit
        ;;
esac

download() {
    local url=$1 destination=$2 checksum=$3
    if [[ ! -f "$destination" ]]; then
        curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 \
            --connect-timeout 15 --max-time 600 --output "$destination.part" "$url" || return
        printf '%s  %s\n' "$checksum" "$destination.part" | sha256sum --check || return
        mv -- "$destination.part" "$destination" || return
    fi
    printf '%s  %s\n' "$checksum" "$destination" | sha256sum --check
}

install_jdk() {
    if [[ -x "$JAVA_HOME/bin/javac" ]] && "$JAVA_HOME/bin/javac" -version 2>&1 | grep -Eq '^javac 25([. ]|$)'; then
        "$JAVA_HOME/bin/javac" -version
        return
    fi
    [[ "$JAVA_HOME" == "$tools_dir/jdk-25" ]] || { printf 'JAVA_HOME must point to JDK 25.\n' >&2; return 1; }
    [[ "$(uname -m)" == x86_64 ]] || { printf 'Automatic Temurin installer supports Linux x86_64. Set JAVA_HOME for another architecture.\n' >&2; return 1; }
    local base=https://github.com/adoptium/temurin25-binaries/releases/download
    local archive="$tools_dir/downloads/$jdk_archive"
    download "$base/$jdk_release/$jdk_archive" "$archive" "$jdk_sha" || return
    local staging
    staging=$(mktemp -d "$tools_dir/jdk-stage.XXXXXX") || return
    tar -xzf "$archive" -C "$staging" --strip-components=1 --no-same-owner || return
    "$staging/bin/javac" -version || return
    [[ ! -e "$JAVA_HOME" ]] || { printf 'Inspect incomplete JDK directory at %s before retrying.\n' "$JAVA_HOME" >&2; return 1; }
    mv -- "$staging" "$JAVA_HOME"
}

install_ghidra() {
    if [[ -x "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" ]]; then
        grep '^application.version=' "$GHIDRA_INSTALL_DIR/Ghidra/application.properties"
        return
    fi
    [[ "$GHIDRA_INSTALL_DIR" == "$tools_dir/ghidra_12.2_PUBLIC" ]] || { printf 'GHIDRA_INSTALL_DIR does not contain an executable analyzeHeadless.\n' >&2; return 1; }
    local base=https://github.com/NationalSecurityAgency/ghidra/releases/download
    local archive="$tools_dir/downloads/$ghidra_archive"
    download "$base/$ghidra_release/$ghidra_archive" "$archive" "$ghidra_sha" || return
    local staging
    staging=$(mktemp -d "$tools_dir/ghidra-stage.XXXXXX") || return
    unzip -q "$archive" -d "$staging" || return
    [[ -x "$staging/ghidra_12.2_PUBLIC/support/analyzeHeadless" && ! -e "$GHIDRA_INSTALL_DIR" ]] || return 1
    mv -- "$staging/ghidra_12.2_PUBLIC" "$GHIDRA_INSTALL_DIR" || return
    rmdir -- "$staging" || return
    grep '^application.version=' "$GHIDRA_INSTALL_DIR/Ghidra/application.properties"
}

install_android() {
    local destination=${REA_JADX_MCP_JAR:-$tools_dir/downloads/$jadx_archive}
    if [[ "$destination" != "$tools_dir/downloads/$jadx_archive" && ! -f "$destination" ]]; then
        printf 'REA_JADX_MCP_JAR must point to an existing copy of the pinned JADX release.\n' >&2
        return 1
    fi
    download "https://github.com/1013503897/jadx-headless-mcp/releases/download/v0.7.1/$jadx_archive" "$destination" "$jadx_sha"
}

if [[ ${1:-} == --android ]]; then
    install_android
    exit
fi

install_python() {
    [[ -x .venv/bin/python ]] || python3 -m venv .venv || return
    .venv/bin/python -m pip --retries 0 --timeout 20 install -r requirements.txt
}

install_rea() {
    local node_bin
    node_bin=$(find_node) || { printf 'REA requires compatible Node.js. Install Node 24.22.1+ in the Node 24 line and set REA_NODE.\n' >&2; return 1; }
    PATH="$(dirname -- "$node_bin"):$PATH" npm --registry=https://registry.npmjs.org/ \
        --fetch-retries=0 --fetch-timeout=45000 --ignore-scripts --no-audit --no-fund \
        install --prefix "$tools_dir" --save-exact "rea-agents@$rea_version" || return
    rea_command --version
}

clone_sources() {
    mkdir -p -- third_party || return
    local failed=0
    if [[ ! -d third_party/rea ]]; then
        git clone --depth 1 --branch "rea-agents-$rea_version" -- \
            https://github.com/morluto/rea.git third_party/rea || failed=1
    fi
    if [[ ! -d third_party/ghidra ]]; then
        git clone --depth 1 --branch "$ghidra_release" -- \
            https://github.com/NationalSecurityAgency/ghidra.git third_party/ghidra || failed=1
    fi
    return "$failed"
}

steps=(install_python install_jdk install_ghidra install_android)
if [[ ${1:-} != --local ]]; then
    steps+=(install_rea clone_sources)
fi

failed=0
for step in "${steps[@]}"; do
    printf '\nRunning %s\n' "$step"
    if ! "$step"; then
        printf 'Setup step failed: %s\n' "$step" >&2
        failed=1
    fi
done
if [[ ${1:-} != --local ]] && ! command -v x86_64-w64-mingw32-gcc >/dev/null; then
    printf '\nMinGW requires a separate authorized install on Ubuntu:\n  sudo apt install gcc-mingw-w64-x86-64\n' >&2
    failed=1
fi
if [[ ${1:-} != --local && -z "$codex_bin" ]]; then
    printf '\nCodex CLI is unavailable. Install it from https://github.com/openai/codex and sign in with ChatGPT.\n' >&2
    failed=1
fi
if (( failed == 0 )) && [[ ${1:-} == --local ]]; then
    printf '\nLocal setup is ready. Run ./run.sh --check-local, then ./run.sh.\n'
elif (( failed == 0 )); then
    printf '\nThe app configures its REA MCP broker per Codex review. Use ./run.sh --check to inspect demo prerequisites.\n'
fi
exit "$failed"
