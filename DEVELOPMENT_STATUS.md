# OctetVellum development status

| Requirement | Status | Verification or blocker |
| --- | --- | --- |
| Workspace and dependency inspection | Verified | Ubuntu 24.04.5 LTS, x86-64, 7.6 GiB RAM, Python 3.12.3, GCC 13.3.0, MinGW GCC 13-win32, Git 2.43.0, and bundled Node 24.22.1. |
| Project Python environment | Verified | Streamlit 1.58.0, Pycairo 1.25.1 with Cairo 1.18.0, and Pytest 8.4.2. `pip check` reported no broken requirements. |
| Java and Ghidra | Verified | Host setup installed official archive SHA-256 matches. Ghidra 12.2 is under `.tools/ghidra_12.2_PUBLIC`, with Temurin JDK 25.0.5.1+2 under `.tools/jdk-25`. |
| Upstream source and notices | Verified | REA `8bb01b5` and Ghidra `8ca90770` were cloned at the selected release tags. Third-party notices are present alongside distributions and source. |
| File validation and PE/ELF/DLL metadata | Verified | Binary inspection tested on nine compiled EXE and ELF fixtures and a temporary MinGW-built DLL with an exported symbol. Test cases include invalid, oversized and symlinked input. |
| Offline Ghidra analysis | Verified | Actual vulnerable and corrected EXE files, a vulnerable ELF, and a temporary MinGW DLL produced real functions, pseudocode, and disassembly. The DLL run recovered 61 functions and its named export. The worker passed isolation checks for a new network namespace, denied external access, hidden host home, and read-only input. |
| Six independent security rules and risk priority | Verified | All six rule IDs were observed on intentionally vulnerable binaries. Corrected and negative Windows builds retain the CFG hardening observation supported by their PE headers. Severity, confidence, evidence and impact contribute separately to the project score. |
| GCC and MinGW samples | Verified | Three GCC ELF and three MinGW PE32+ samples compiled. Three supplemental Clang/GNU ld PE32+ samples also compiled. All nine are fingerprinted and were inspected without executing them. |
| PDF and JSON reporting | Verified | Both exports were generated from a full vulnerable EXE Ghidra run with 88 functions, 1,500 strings and eight findings. PDF text includes the SHA-256 and all six rule IDs, and the JSON excludes the known dummy credential values. |
| REA installation, selected provider and MCP discovery | Verified | REA 6.10.1, its official Ghidra provider check and an actual upstream MCP session were verified. Session metadata selected Ghidra 12.2 and matched the sample hash. The Codex app-server discovered the project's single allowlisted broker tool. No persistent registration was written. |
| REA Ghidra inventory through the broker | Verified | The first host run failed during `list_procedures`. Local reproduction showed file-descriptor exhaustion while compiling the REA bridge. After changing the worker limit from 256 to 1,024, the actual provider integration test passed on the Ubuntu host in 17.46 seconds. |
| Codex CLI authentication | Verified | `/usr/lib/chatgpt/resources/codex` reports version `0.167.0-alpha.3.2` and `Logged in using ChatGPT`. |
| Authenticated Codex invocation and AI analysis | Verified | The consented end-to-end cloud test passed on the Ubuntu host in 68.33 seconds. It completed static analysis of the educational EXE, verified the REA tool call, and checked that every structured AI claim was accounted for after validation. |
| AI claim validation and unsupported claims | Verified | Structured validation, static evidence matching, redaction, duplicate suppression, and rejection of unsupported examples passed automated checks. The educational EXE also completed the live validation workflow on the Ubuntu host. |
| Dashboard comparison and report controls | Verified | AppTest verified page navigation, actual result comparisons and report controls. A separate AppTest supplied a real MinGW fixture to the upload widget and verified authorization, the background Ghidra result, the evidence explorer and both report controls. |
| EXE and APK dashboard scope | Verified | The upload UI lists `.exe` and `.apk` only. Worker tests reject legacy extensions, an ELF renamed to `.exe`, and a ZIP missing the manifest. AI mode additionally requires explicit consent and an eligible classroom file hash. |
| Offline Android code and permissions | Verified | The REA-pinned JADX 0.7.1 JAR passed SHA-256 verification. OWASP Java Playground recovered 240 of 838 reported top-level classes and two explicit permission references. Appium ApiDemos recovered 240 of 2,876 classes. OctetVellum reports omitted classes and permits PDF and JSON downloads. |
| Standalone REA Android inventory | Verified | The Android provider returned 2,876 classes for Appium ApiDemos without a model using the restricted local REA workflow. The REA result verified the staged sample SHA-256. |
| Consented APK AI review | Implemented, live verification pending | The APK path checks the Appium release hash and explicit consent. REA Android inventory was verified locally and evidence matching tested independently. Live model verification requires consenting to a run through the dashboard. |
| Windows requested execution level | Verified | A test EXE compiled with a MinGW resource containing `asInvoker` returned the correct level, UI access and language ID without running the EXE. |
| Persistent analysis history | Verified | A fresh dashboard session reopened saved permission evidence, downloaded reports, and compared earlier runs without calling an analyzer. The classroom history contains real runs of `vulnerable.exe`, `corrected.exe`, and `owasp-playground.apk`. |
| EXE cold-start worker reliability | Verified on the vulnerable EXE | Two cold runs exited with code 152 at the worker CPU limit. Limiting JVM JIT warmup while retaining the existing limits produced 88 functions, 1,500 strings, and findings from all six EXE rules on the same fixture. The final focused suite passed all 11 tests, including both dashboard upload flows. |
| Application startup and HTTP health | Verified | `./run.sh` starts Streamlit on `127.0.0.1:8501` and asks the system browser opener to open the dashboard. A launcher test verified the requested URL and HTTP health. `./run.sh --check` checks demo prerequisites and fixture hashes without a model request. |
| Codex model selection and token reporting | Verified locally | Configured model overrides are passed to Codex, and reported input, cached input, output and reasoning token counts are saved in the analysis record and exposed in the Security Report. Controlled event and export tests passed. Live reporting of the new fields remains to be checked in an authorized host session. |
| Browser access from a separate network namespace | Blocked | The in-app browser returned `net::ERR_CONNECTION_REFUSED` against the workspace launcher's private loopback. Launch from a regular terminal to reach the app in your local browser. |
| Experiment A | Verified | Local static analysis on nine fixtures yielded 22 true positives, 0 false positives, 0 false negatives, and precision, recall and F1 of 1.00. Total analysis time was 172.625 s. |
| Experiment B | Verified | AI claims before validation on the same nine fixtures yielded 22 true positives, 0 false positives, 0 false negatives, and precision, recall and F1 of 1.00. Total analysis time through pre-validation output was 566.087 s. |
| Experiment C | Verified | Hybrid analysis after validation on the same nine fixtures yielded 22 true positives, 0 false positives, 0 false negatives, and precision, recall and F1 of 1.00. Total workflow time was 567.753 s. |
| PHP source analysis | Verified | Semgrep CE 1.187.0 is installed. After fixing the offline worker's launcher and PHP002 pattern syntax, the real scanner detected all four expected rule types on the vulnerable fixture and no findings on the corrected or negative fixtures. Both focused PHP tests passed. |
| Academic documentation | Verified | README, technical guide, viva guide, evaluation manifest and observed benchmark output are present. |
| OctetVellum branding and compatibility | Verified | All three saved demo runs opened under the new name. The archived PDF and newly exported reports use the new branding. Existing history IDs, sample hashes, and evidence were preserved. Fresh GCC, MinGW, and supplemental PE builds contain the updated fixture banner. |
| Automated tests | Verified | The full suite passed 42 tests and skipped two. In this environment the REA Ghidra Unix socket probe was denied, and the live Codex test also requires explicit cloud consent. |
| Git checkpoints | Blocked | `git init` reported `.git/branches/: Read-only file system`. Git initialization and commits require the normal Ubuntu terminal. |

## Host verification for blocked integrations

Open one regular Ubuntu terminal in the project folder for the app and one for the focused tests. Run `./run.sh` and open `http://127.0.0.1:8501` in a browser on that host.

```bash
./setup.sh --php
.venv/bin/python -m pytest -q -rs tests/test_php.py
.venv/bin/python -m pytest -vv -s tests/test_integrations.py -k actual_rea_ghidra_provider
OCTETVELLUM_TEST_CLOUD=1 .venv/bin/python -m pytest -vv -s tests/test_integrations.py -k live_cloud_assisted
.venv/bin/python -m evaluate --cloud-consent
```

The last two commands authorize sending redacted evidence from compiled classroom samples to ChatGPT. The evaluation records measurements only after every sample in an experiment completes.

The completed Ubuntu benchmark is in [evaluation.json](docs/evaluation.json). All three experiments produced identical sample-and-rule labels for this purpose-built cohort. The benchmark measures classroom performance and does not establish a detection improvement after validation.
