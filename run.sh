#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

headless=false
case "${1:-}" in
    '') ;;
    --no-browser) headless=true ;;
    --check|--check-local) ;;
    --help|-h)
        printf '%s\n' 'Usage: ./run.sh [--check | --check-local | --no-browser]'
        printf '%s\n' 'With no options, start OctetVellum and open the dashboard in your browser.'
        exit 0
        ;;
    *) printf '%s\n' 'Usage: ./run.sh [--check | --check-local | --no-browser]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then
    printf '%s\n' 'Usage: ./run.sh [--check | --check-local | --no-browser]' >&2
    exit 2
fi

if [[ ! -x .venv/bin/python ]]; then
    printf '%s\n' 'The project environment is missing. Run ./setup.sh --local first.' >&2
    exit 1
fi
if ! .venv/bin/python -c 'import streamlit' >/dev/null 2>&1; then
    printf '%s\n' 'Streamlit is missing from .venv. Run ./setup.sh --local first.' >&2
    exit 1
fi

if [[ ${1:-} == --check || ${1:-} == --check-local ]]; then
    exec .venv/bin/python - "$1" <<'PY'
from hashlib import file_digest
from pathlib import Path
from sys import argv

from engines.ghidra_engine import ghidra_status
from engines.jadx_engine import jadx_status
from workflow import _educational_fingerprint, availability

checks = [("Local EXE analysis", "local"), ("Local APK decompilation", "apk_code")]
if argv[1] == "--check":
    statuses = availability()
    checks += [("AI-assisted EXE analysis", "ai"), ("AI-assisted classroom APK review", "apk_ai")]
else:
    statuses = {"local": ghidra_status(), "apk_code": jadx_status()}
for label, key in checks:
    status = statuses[key]
    print(f"{label} — {'ready' if status['available'] else 'unavailable'}")
    print(f"  {status['detail']}")

fixtures_ready = True
for filename in ("vulnerable.exe", "corrected.exe"):
    fixture = Path("samples/bin") / filename
    try:
        with fixture.open("rb") as file:
            verified = _educational_fingerprint(file_digest(file, "sha256").hexdigest())
    except OSError:
        verified = False
    fixtures_ready &= verified
    print(f"{fixture} — {'verified' if verified else 'missing or does not match the classroom manifest'}")

try:
    import cairo
except ImportError:
    print("PDF export — unavailable. Run ./setup.sh --local to install Pycairo.")
    pdf_ready = False
else:
    print("PDF export — ready")
    pdf_ready = True

if argv[1] == "--check":
    print("Cloud access, model availability and remaining quota are checked during an authorized AI run.")
raise SystemExit(0 if all(statuses[key]["available"] for _, key in checks) and fixtures_ready and pdf_ready else 1)
PY
fi

upload_limit_mib=$(.venv/bin/python -c 'from workflow import MAX_APK_SIZE; print(MAX_APK_SIZE // (1024 ** 2))')
exec .venv/bin/python -m streamlit run app.py \
    --server.address 127.0.0.1 --server.port 8501 --server.headless "$headless" \
    --server.maxUploadSize "$upload_limit_mib" --browser.gatherUsageStats false --theme.base light \
    --theme.primaryColor '#9a4d2c' --theme.backgroundColor '#f5f2e9' \
    --theme.secondaryBackgroundColor '#ebe7dd' --theme.textColor '#302d28'
