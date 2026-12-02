# OctetVellum

Local static security analysis for Android APKs. Attach an authorized APK and click **Start analysis**. OctetVellum inspects the file without installing or launching it and shows the evidence behind each finding.

## Install and run

Use Ubuntu 24.04 on x86-64. The initial install downloads dependencies. After setup, APK inspection and reporting work offline.

```bash
sudo apt update
sudo apt install -y git curl bubblewrap util-linux gcc \
  python3 python3-venv python3-dev libcairo2-dev pkg-config
git clone https://github.com/BoltTaha/octetvellum.git
cd octetvellum
./setup.sh --local
./run.sh --check-local
./run.sh
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501) if the browser stays closed. Use `./run.sh --no-browser` to start it without opening a browser. Local setup installs Java and a checksum-pinned JADX bridge. Codex and Node.js are optional.

### Windows via WSL 2

The setup and sandboxed JADX worker require Linux. On an x86-64 Windows PC, use Ubuntu 24.04 inside WSL 2. This route has not been tested end to end on Windows.

1. In Administrator PowerShell, run `wsl --install -d Ubuntu-24.04`. Restart if prompted, then check that Ubuntu shows version 2 in `wsl -l -v`.
2. Open the Ubuntu terminal, run `cd ~`, then follow the Linux install commands above through `./run.sh --check-local`. Keep the clone in the Ubuntu home directory.
3. If the readiness check passes, run `./run.sh --no-browser` and open [http://localhost:8501](http://localhost:8501) in your Windows browser.

[Install Ubuntu on WSL 2](https://documentation.ubuntu.com/wsl/latest/guides/install-ubuntu-wsl2/) · [Access a WSL app from Windows](https://learn.microsoft.com/en-us/windows/wsl/networking)

## Analyze an APK

1. In **New Analysis**, attach an authorized `.apk` up to **64 MiB** and click **Start analysis**.
2. Review the manifest permissions, components, and recovered classes in **Reverse Engineering Explorer**. **Vulnerability Dashboard** links observations to their supporting evidence.
3. In **Security Report**, the PDF opens with a plain-English overview. Download the JSON or a ZIP of saved Java-like class bodies as needed.
4. Reopen an earlier result from **Saved Runs**, or use **Comparison** to compare two APK scans. The local history database stores structured results. Legacy non-APK records are hidden in this version.

For a classroom demo, use an authorized APK. The repo excludes APK binaries. Public examples include the [OWASP Java Playground](https://github.com/OWASP/MASTG-Hacking-Playground/releases/tag/1.1) for local inspection and the pinned [Appium ApiDemos 6.0.18](https://github.com/appium/android-apidemos/releases/tag/v6.0.18) fixture for optional AI review. If running tests on these samples, save them as `samples/downloads/owasp-playground.apk` and `samples/downloads/ApiDemos-debug.apk`.

## How analysis works

The 14 local rules check four manifest settings and ten patterns in recovered code. Review [all 14 rules and their Android references](output/pdf/OctetVellum_Architecture.pdf) in the architecture guide. Re-scan earlier APKs to evaluate the eight new code rules.

```mermaid
flowchart TB
    A["Attach authorized APK"] --> B["Validate APK and record SHA-256"]
    B --> M["Read Android manifest"]
    B --> D["Recover selected DEX classes with JADX"]
    M --> C["Evaluate APK rules"]
    D --> C
    C --> R["Save evidence and render report locally"]
    C -->|Pinned Appium APK and consent| E["REA inventory and Codex review"]
    E --> F["Validate claims against local evidence"]
    F --> R
```

The manifest records permissions the APK requests. Runtime grants and use depend on device settings and behavior. JADX reconstructs Java-like class bodies from DEX. OctetVellum saves up to **240 class bodies** and **2 million characters**, prioritizing manifest components and app classes. Recovery can omit other classes and does not cover native libraries such as Flutter's compiled Dart code.

For Eventora, upload your authorized APK locally, then open **Comparison → Eventora source**. The comparison uses a pinned GitHub source snapshot. Upload the matching APK under **Matching APK for asset checks** to include asset verification. The scan SHA-256 verifies the supplied APK's identity.

## Optional AI classroom review

Install [Node.js](https://nodejs.org/en/download) compatible with REA (Node 24.22.1 is a tested configuration), npm, and the [Codex CLI](https://developers.openai.com/codex/cli/). Sign in with `codex login`, run `./setup.sh`, and then `./run.sh --check`. On the exact pinned Appium APK, select **AI-assisted analysis** and approve cloud review. The app sends selected observations and evidence IDs and validates the model response against its local findings. The APK and recovered code stay local. The PDF uses any saved Codex explanations when available. PDF download itself works locally.

- [Technical guide](docs/TECHNICAL_GUIDE.md)
- [Viva guide](docs/VIVA_GUIDE.md)
- [Third-party tools and notices](third_party/README.md)

Run tests with `.venv/bin/python -m pytest -q -rs`. The live Codex test requires explicit opt-in and the pinned classroom APK.
