# OctetVellum

**Static binary analysis and evidence-backed security review**

OctetVellum inspects authorized Windows executables and Android packages without running or installing them. It reconstructs code, ties security observations to evidence you can inspect, and exports the results as PDF and JSON. The dashboard runs locally on Ubuntu. An optional Codex review is available for selected classroom fixtures.

[Quick start](#quick-start) · [Architecture](#architecture) · [Classroom demo](#classroom-demo) · [Tests and evaluation](#tests-and-evaluation) · [Contributing](#contributing)

**See an actual run** in the [sample EXE assessment PDF](docs/demo/vulnerable-exe-assessment.pdf) or inspect its [JSON evidence](docs/demo/vulnerable-exe-assessment.json).

## What you can inspect

| Input or view | Evidence available |
| --- | --- |
| **Windows EXE** · up to 10 MiB | PE headers, imports, mitigations, requested execution level when declared, and recovered functions, assembly, strings, and cross-references. |
| **Android APK** · up to 64 MiB | Manifest permissions and components, reconstructed Java-like classes, and recovered permission references with class and line locations. |
| **Vulnerability Dashboard** | Findings with severity, confidence, the rule condition, and a short evidence excerpt when available. Open the recovered function or class for context, or use **Rule coverage** to see the evidence available for each check. |
| **Saved Runs and Comparison** | Search by filename or SHA-256, reopen a result, and compare findings across runs without repeating analysis. |
| **Security Report** | Download a PDF with named findings, one-line evidence excerpts, and per-rule coverage. Export the saved reconstructed code as a ZIP with an index, or download the structured results as JSON. APK PDFs also include permissions and components. |

## Quick start

The install commands below target **Ubuntu 24.04 on x86-64**. Use a regular Ubuntu terminal with access to GitHub and PyPI. Local static analysis needs no ChatGPT sign-in, Node.js, Wine, or Android emulator.

```bash
sudo apt update
sudo apt install -y git curl unzip bubblewrap util-linux gcc \
  python3 python3-venv python3-dev libcairo2-dev pkg-config
git clone https://github.com/BoltTaha/octetvellum.git
cd octetvellum
./setup.sh --local
./run.sh --check-local
./run.sh
```

The setup script installs Python dependencies in `.venv` and downloads hash-verified JDK 25, Ghidra 12.2, and the JADX headless bridge into `.tools`. Pycairo provides PDF export. [Third-party tools and notices](third_party/README.md)

Open [http://127.0.0.1:8501](http://127.0.0.1:8501). In **New Analysis**, upload `samples/bin/vulnerable.exe`, confirm authorization, and select **Local static analysis**. Open **Vulnerability Dashboard** when the run finishes. Try `samples/bin/corrected.exe` and compare the two runs under **Comparison**. To check Android analysis, provide an authorized APK from the classroom demo section below.

### Rebuild the classroom samples

```bash
sudo apt install -y gcc-mingw-w64-x86-64
./samples/build.sh mingw     # Windows EXE fixtures
./samples/build.sh elf       # Linux ELF fixtures
.venv/bin/python -m pytest -q -rs
```

The build script refreshes the fixture SHA-256 manifest for the rebuilt files. APK analysis takes a prebuilt APK as input. Use the original Android project and its build toolchain if you need to rebuild an APK.

### Enable optional AI-assisted analysis

Install a [compatible Node.js release](https://nodejs.org/en/download) with npm and the [Codex CLI](https://developers.openai.com/codex/cli/). Node.js 24.22.1 is a tested configuration. Install MinGW with the package above for the full fixture set. Sign in using `codex login`, run `./setup.sh` to install REA and the full demo tools, and use `./run.sh --check` to check all modes. Each AI-assisted scan asks for cloud consent.

### Startup and troubleshooting

| Situation | What to check |
| --- | --- |
| Open the dashboard manually | Run `./run.sh --no-browser` and visit the localhost address above. |
| Check which modes are ready | Use `./run.sh --check-local` for offline modes or `./run.sh --check` for local and AI-assisted modes. |
| REA cannot locate a compatible Node.js runtime | Put a supported Node.js executable and npm on PATH, or point `REA_NODE` at the executable. |
| The APK runs as manifest-only analysis | Run `./setup.sh --android` and check the **Local APK decompilation** status. |
| REA or Ghidra reports `Operation not permitted` | Check worker isolation from a regular Ubuntu terminal. Restricted containers and sandboxes can deny the required namespace or Unix socket. |
| Codex is missing or signed out | Install or locate the CLI, then check `codex login status` from the same terminal. Use `OCTETVELLUM_CODEX_BIN` for a custom path. |

## Architecture

### Local evidence pipeline

Both file types pass through input validation and SHA-256 calculation. The EXE path reads PE metadata and uses Ghidra Headless. The APK path reads the manifest and uses JADX to reconstruct selected DEX classes. Independent rules connect the recovered evidence to findings.

```mermaid
flowchart TB
    UI["Streamlit dashboard"] --> V["Validate input and hash"]
    V -->|EXE| EXE["PE metadata and Ghidra"]
    V -->|APK| APK["Android manifest and JADX"]
    EXE --> E["Structured static evidence"]
    APK --> E
    E --> R["Independent security rules"]
    R --> F["Redacted result"]
    F --> S["Local SQLite history"]
    F --> O["Evidence views and reports"]
    S -. Reopen .-> O
```

Both modes use Ghidra for Windows binaries and JADX for Android DEX. The project has seven EXE rules and six APK rules. The dashboard reports rule-assigned confidence alongside severity. [Coverage, sources, and confidence thresholds](docs/TECHNICAL_GUIDE.md#rule-design)

### Optional AI review and validation

For an AI-assisted run, OctetVellum verifies an eligible file hash and asks for explicit cloud consent. The eligible inputs are project-built classroom EXEs in the local hash manifest and the pinned Appium ApiDemos APK. Codex CLI uses your ChatGPT sign-in. The review session can request a bounded, read-only inventory through REA and Model Context Protocol (MCP). After validation, the dashboard starts a separate, tool-free Codex session to explain up to 16 findings using their rule details and locations. The PDF labels that wording and preserves the rule evidence, ratings, and remediation. The PDF uses local explanations if this second step is unavailable. Local mode generates the report offline.

```mermaid
sequenceDiagram
    participant U as User
    participant A as OctetVellum
    participant C as Codex
    participant R as Local REA broker
    U->>A: Select AI review and consent
    A->>A: Verify fixture hash and collect local evidence
    A->>C: Send bounded, redacted evidence
    C->>R: Request inventory for the staged fixture
    R-->>C: Return bounded addresses or class count
    C-->>A: Return structured claims with evidence IDs
    A->>A: Validate and deduplicate claims against local evidence
    A->>C: Request plain-language explanations of verified findings
    C-->>A: Return wording keyed to findings
    A-->>U: Show findings and report downloads
```

EXE review can send bounded, redacted evidence and recovered excerpts. APK review sends selected local rule summaries and evidence IDs, and REA supplies the class count. The APK and its reconstructed source stay local. The standalone REA option on eligible samples performs the inventory locally without starting a model. [Technical guide](docs/TECHNICAL_GUIDE.md#checking-a-proposed-finding) · [REA integration and notices](third_party/README.md)

**Download PDF** saves a PDF built locally from the selected result. Codex only runs during an opted-in AI analysis. Its saved explanations, when available, appear in subsequent downloads of that run.

### Run lifecycle and storage

```mermaid
stateDiagram-v2
    [*] --> Running: Start authorized analysis
    Running --> Completed: Evidence collected
    Running --> Partial: Limited evidence collected
    Running --> Failed: Analysis error
    Running --> Cancelled: User cancels
    Completed --> Saved
    Partial --> Saved
    Failed --> Saved
    Cancelled --> Saved
    Saved --> Opened: Select in Saved Runs
```

The dashboard binds to loopback. Local worker processes stage read-only inputs and use network isolation, timeouts, and output limits. Completed and partial runs retain their redacted results. Failed and cancelled runs retain status and file details. If the history database cannot be written, the current session can still show the result. The original upload is temporary.

The default history database is `.octetvellum/history.sqlite3`. Earlier installs can reopen `.reversai/history.sqlite3` directly. Reopen a report from **Saved Runs** after a restart, or use **Open previous runs for this file** after selecting a file the app recognizes by SHA-256.

## Classroom demo

| Sample | How to obtain it | What to show |
| --- | --- | --- |
| `vulnerable.exe` and `corrected.exe` | Included under `samples/bin/`. Rebuild with `./samples/build.sh mingw`. | Compare local findings and mitigation evidence. The corrected build can still show a CFG hardening observation. |
| `owasp-playground.apk` | Download to `samples/downloads/` from [OWASP Java Playground 1.1](https://github.com/OWASP/MASTG-Hacking-Playground/releases/tag/1.1). | Open **Permissions** and **Recovered code**. Compare a manifest declaration with a recovered class and line reference. |
| `ApiDemos-debug.apk` | Download to `samples/downloads/` from [Appium ApiDemos 6.0.18](https://github.com/appium/android-apidemos/releases/tag/v6.0.18). | Try **Verify inventory with standalone REA**. An AI review requires the pinned file hash and separate cloud consent. |
| Eventora and FastTrack APKs | Use authorized local copies if available. | Use **Local static analysis** to inspect permissions, components, and rule coverage. |

Run the samples in advance to populate **Saved Runs**. During the demo, open a Windows result and start with **Reverse Engineering Explorer → How this EXE was checked**. Follow a finding to its evidence, compare both EXEs, then open the saved APK permission view. Download the PDF or JSON from **Security Report**. [Viva guide](docs/VIVA_GUIDE.md)

### Eventora source comparison

With an authorized local copy of `Test/Eventora/app-release.apk`, scan it under **New Analysis**, then open **Comparison → Eventora source**. The table compares the built APK with a pinned revision of `BoltTaha/eventora-planner`. It checks the application ID, explicitly declared permissions, exported components, and bundled assets. The asset check compares each APK asset against the full Git blob hash and requires that the APK match the saved scan's SHA-256.

The side-by-side view shows `MainActivity.kt` and the Java-like class produced by JADX. DEX recovery covers the Android layer. Eventora's Flutter release packages its Dart application code in native `libapp.so` libraries, outside this comparison's code recovery scope. [Flutter Android compilation](https://docs.flutter.dev/resources/faq#how-does-flutter-run-my-code-on-android)

### How to interpret results

- Ghidra pseudocode and JADX output reconstruct aspects of the shipped program. Stripped symbols, obfuscation, and extraction limits affect coverage.
- Findings describe static observations. Runtime reachability, exploitability, and actual permission grants require separate evidence.
- APK code recovery handles up to 16 DEX files totaling 48 MiB after extraction, and exports up to 240 classes and 2 million Java characters. Native code in APKs and dynamically loaded code are outside the current analysis.
- ELF and DLL analysis is available in the Python workflow. The dashboard upload accepts EXE and APK files.

## Configuration

| Setting | Purpose |
| --- | --- |
| `GHIDRA_INSTALL_DIR` and `JAVA_HOME` | Use an existing compatible Ghidra installation or JDK. |
| `REA_NODE` and `REA_JADX_MCP_JAR` | Use an explicit Node.js executable or the pinned JADX bridge JAR. |
| `OCTETVELLUM_CODEX_BIN` | Point to a specific Codex CLI executable. |
| `OCTETVELLUM_CODEX_MODEL` | Set a model ID for AI-assisted review. |
| `OCTETVELLUM_HISTORY_DIR` | Store local run history in a different directory. |

Existing `REVERSAI_` settings are accepted as fallbacks. Run `./setup.sh --rea-plan` to preview the documented REA configuration. The app configures its local MCP broker per AI review.

## Tests and evaluation

Run the local test suite from the project root. Integration cases can skip when the required engines, sample files, or isolation capabilities are unavailable.

```bash
.venv/bin/python -m pytest -q -rs
```

The recorded evaluation covers **nine labeled EXE and ELF fixtures**, counting each sample and rule pair once. The raw and validated AI results come from the same assisted runs. APK analysis is evaluated separately through integration tests. [Recorded evaluation and ground truth](docs/evaluation.json)

| Experiment | True positives | False positives | False negatives | Total time |
| --- | ---: | ---: | ---: | ---: |
| Local static analysis | 22 | 0 | 0 | 172.625 s |
| AI claims before validation | 22 | 0 | 0 | 566.087 s |
| Hybrid validated analysis | 22 | 0 | 0 | 567.753 s |

These measurements apply to the classroom fixtures and the recorded test environment.

<details>
<summary>Rebuild the full evaluation fixtures and rerun the experiments</summary>

Build the ELF and MinGW fixtures with the first command, then build the supplemental PE fixtures with the second. The supplemental build needs Clang, GNU `ld`, and `llvm-dlltool-18`.

```bash
./samples/build.sh all
./samples/build.sh supplemental-pe
```

These optional commands explicitly authorize sending eligible classroom evidence to ChatGPT. The evaluation command writes new results to `docs/evaluation.json`.

```bash
OCTETVELLUM_TEST_CLOUD=1 .venv/bin/python -m pytest -q -rs tests/test_integrations.py -k live_cloud_assisted
.venv/bin/python -m evaluate --cloud-consent
```

</details>

The Python workflow also supports a separate Semgrep-based PHP source analysis. Set it up with `./setup.sh --php` and test it with `.venv/bin/python -m pytest -q tests/test_php.py`. See [Development status](DEVELOPMENT_STATUS.md) for host verification, suite results, and open integration checks.

## Contributing

Fork the repository, clone your fork, and run setup from the checkout. Use the classroom fixtures to verify changes before opening a pull request. Include the input format, analysis mode, and relevant test results when reporting an issue. Share redacted evidence or a suitable classroom fixture when a binary cannot be shared.

| Location | Responsibility |
| --- | --- |
| [`app.py`](app.py) and [`workflow.py`](workflow.py) | Dashboard, input validation, and analysis orchestration |
| [`engines/`](engines/) and [`ghidra_scripts/`](ghidra_scripts/) | Binary and APK inspection, REA and Codex integration, and Ghidra evidence export |
| [`security/`](security/) | Rule definitions, evidence validation, risk scoring, and redaction |
| [`run_history.py`](run_history.py) and [`reporting/`](reporting/) | Local history and report exports |
| [`samples/`](samples/) and [`tests/`](tests/) | Classroom fixtures, expected findings, and tests |
| [`docs/`](docs/) | Technical guide, viva guide, archived reports, and evaluation |

Third-party license information is listed in [Third-party components](third_party/README.md). The repository currently has no project-wide license.
