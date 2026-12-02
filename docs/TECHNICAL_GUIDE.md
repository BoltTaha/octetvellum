# OctetVellum technical guide

The OctetVellum dashboard investigates authorized educational Windows EXE and Android APK files without running them. Its EXE analysis uses an independent evidence model and contextual security rules that can also check conclusions proposed by an AI assistant. The binary engine retains ELF and DLL support for research and testing.

## Reading a compiled artifact

The file inspector reads the signature and bounded binary tables, confirms the format, and calculates SHA-256. The hash identifies the analyzed bytes and lets the application recognize approved classroom fixtures for AI review. Headers and tables provide architecture, entry point, sections, dependencies, imported or exported symbols, and selected executable hardening flags.

Ghidra Headless opens the staged file inside a restricted worker with no external network interfaces. Disassembly decodes machine instructions into assembly. Decompilation reconstructs a C-like view from instructions and data-flow analysis. Optimization, missing symbols, indirect control flow, and inferred types can affect that reconstruction. A function cross-reference records where one address refers to another. A control-flow block groups instructions and identifies observed successor blocks.

The exporter records each function, its recovered pseudocode, bounded instructions, call sites, cross-references, and blocks. It also records discovered strings and their references. Missing evidence stays unavailable. Export caps may omit functions, instructions, or references on larger samples. [Ghidra project and documentation](https://github.com/NationalSecurityAgency/ghidra)

## Analysis components

```mermaid
flowchart TB
    UI["Streamlit dashboard"] --> S["Validate and stage file"]
    S --> G["Offline Ghidra and metadata"]
    G --> E["Independent evidence record"]
    E --> L["Python security rules"]
    E --> C["Consented Codex review"]
    C --> M["Read-only REA MCP broker"]
    M --> R["REA Ghidra provider"]
    C --> V["Independent evidence validation"]
    E --> V
    L --> P["Findings and reports"]
    V --> P
```

Local mode uses the binary reader, Ghidra Headless, and the Python rules. It needs the analysis runtime and worker isolation on the installed host. The separately labeled metadata-only diagnostic verifies what the file headers can establish if Ghidra is unavailable. Its result sets `complete` to `false`.

AI-assisted mode adds a fresh Codex CLI session using the existing ChatGPT login, once the upload matches a locally built classroom fixture and the presenter consents to sending extracted evidence. The scoped MCP broker exposes one argument-free read-only operation. It opens the predetermined file through the REA Ghidra provider and returns bounded procedure addresses. The prompt carries a bounded, redacted evidence index. The workflow requires a successful recorded REA inventory and a valid structured response before treating the AI review as complete. [REA](https://github.com/morluto/rea) · [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-06-18) · [Codex non-interactive mode](https://developers.openai.com/codex/noninteractive/)

The worker stages a regular bounded input with read-only permissions in a private directory. It applies subprocess timeouts, execution limits, controlled arguments, and cancellation. Binary strings, pseudocode, and imported names are handled as data. The localhost UI asks for authorization before analysis and separately asks for cloud evidence consent. The uploaded program is never executed.

### Android APK analysis

The APK reader decodes the binary `AndroidManifest.xml` and reads bounded standard DEX entries. Read-only DEX files go to the pinned JADX engine in a networkless worker. It reconstructs Java-like classes and reports coverage. OctetVellum prioritizes manifest components, links component observations to matching recovered classes, and records explicit permission literals and constants by reconstructed class and line. The same-line classification identifies selected permission requests or checks for manual review. Static observations leave runtime behavior and reachability unverified. [REA Android workflow](https://github.com/morluto/rea/blob/main/docs/guides/android/android-analysis.md)

For the pinned classroom APK, standalone REA independently returns a hash-verified class inventory through its Android provider. With AI enabled, Codex receives fixed rule explanations, labels and evidence IDs for up to 40 local observations, plus the REA class count. Independent validation requires the exact local rule and evidence ID and preserves the original evidence. The APK and its reconstructed source stay local. Windows EXEs can also use standalone REA Ghidra inventory on project fixtures. The Windows explorer reports embedded `requestedExecutionLevel` values and recovered token API call sites. [Windows application manifests](https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests)

## Rule design

| Rule | Evidence used | Interpretation limits |
| --- | --- | --- |
| R001 · Hardcoded credential | A credential-labeled literal, its cross-reference in authentication context, and a comparison call | Runtime authorization and credential validity need independent verification |
| R002 · Unsafe memory handling | A call to an unbounded routine with a recovered fixed destination and a nonlocal source, when available | A direct call with incomplete bounds goes to manual review. Caller constraints and runtime reachability remain open |
| R003 · Weak cryptography | A direct call to a known deprecated primitive in a security-related function | A name or a documentation string provides insufficient context |
| R004 · Insecure randomness | A direct call to a non-cryptographic generator in a security-related function | Dice and display helpers are excluded by contextual checks |
| R005 · Missing mitigations | Applicable PE header or ELF program and dynamic metadata | Missing flags describe hardening. Unsupported or ambiguous indicators are recorded as unavailable |
| R006 · Embedded sensitive data | A labeled sensitive pattern with a reference from code | The label suggests a review candidate. Values are redacted and sensitivity is unverified |
| R007 · Writable and executable PE section | Both write and execute flags on a nonempty section | A header hardening observation. Runtime page permissions remain unverified |

The Windows checks cover examples from [MITRE's buffer bounds guidance](https://cwe.mitre.org/data/definitions/120.html), [Microsoft's compiler mitigations](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard), and the [PE section flag specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#section-flags).

| Android rule | Static signal | Interpretation limits |
| --- | --- | --- |
| APK001 · Application debugging | Manifest explicitly declares `debuggable=true` | Build setting |
| APK002 · Cleartext traffic | Manifest explicitly enables cleartext under the checked target/configuration conditions | Network behavior may depend on app code or platform policy |
| APK003 · Backup | Manifest explicitly enables backup | Backup scope and platform rules require review |
| APK004 · Exported component | Explicitly exported component lacks a declared permission, after exclusions for launchers and protected providers | Check whether outside callers are expected and what the component allows |
| APK005 · Deprecated digest | Reconstructed call refers to MD5 or SHA-1 | Security-sensitive use remains unverified |
| APK006 · WebView debugging | A recovered statement explicitly enables debugging on Android's WebView | Review build conditions and runtime reachability |

Android references include [exported-component access control](https://developer.android.com/privacy-and-security/risks/access-control-to-exported-components), [cleartext communication](https://developer.android.com/privacy-and-security/risks/cleartext-communications), [WebView debugging](https://developer.android.com/reference/android/webkit/WebView#setWebContentsDebuggingEnabled(boolean)), and [OWASP MASVS](https://mas.owasp.org/MASVS/).

Other common areas for manual review include Android certificate validation, app secrets, and WebView bridges. For Windows, memory lifetime errors, search-path handling, and dependency advisories need additional analysis. A CVE match requires both a reliable software or dependency identity and its affected version. The scanner works from sample evidence and has no live CVE matching. [Android TLS](https://developer.android.com/privacy-and-security/security-ssl) · [Android hardcoded secrets](https://developer.android.com/privacy-and-security/risks/hardcoded-cryptographic-secrets) · [Android WebView bridges](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges) · [NVD applicability](https://nvd.nist.gov/developers/vulnerabilities)

Confidence is a rule-assigned evidence label. **High** can mean a PE flag or an explicit Android manifest attribute was read directly. **Medium** can mean a code call and its context support an observation with remaining uncertainty. **Low** can mean a call is present but the bounds or its security purpose need manual review. The label concerns the specific observation. Runtime exploitability is a separate question.

Risk priority is a 0–100 academic score. It combines 35% technical severity, 25% detection confidence, 25% evidence strength, and 15% potential impact. Severity receives the largest weight to keep technical consequences visible. Confidence and evidence together give strong static support enough influence to prioritize review. The weights and categorical thresholds are classroom choices. The UI and report show severity, confidence, and evidence beside the score.

## Checking a proposed finding

```mermaid
flowchart TB
    A["Codex structured claim"] --> B["Check schema and reference IDs"]
    B --> C{"All references present?"}
    C -- No --> R["Record unsupported claim"]
    C -- Yes --> D["Recompute rule and context"]
    D --> E{"One matching observation?"}
    E -- No --> R
    E -- Yes --> F["Deduplicate and classify"]
```

An evidence identifier gives a canonical address-based string, function, call, or cross-reference, or a normalized mitigation name. Each proposed finding must cite the complete required evidence of one eligible rule candidate. The validator rejects nonexistent identifiers, real but unrelated evidence, and ambiguous matches. It deduplicates by rule and target, then assigns confidence and classification using the independent rules. Unsupported claims are available for audit. That separation prevents raw model text from being treated as a finding.

## Build and evaluate

`./samples/build.sh elf` builds the GCC Linux artifacts. `./samples/build.sh mingw` uses `x86_64-w64-mingw32-gcc` to build Windows EXEs. `./samples/build.sh supplemental-pe` uses Clang, `llvm-dlltool-18`, and GNU PE linking to produce separately named Windows artifacts for supplemental verification. The corrected and negative PE samples enable ASLR, high-entropy flags, and NX and retain the separately recorded CFG gap. The active source and linker settings establish the ground truth in `samples/expected_findings.json`.

The experimental unit is one fixture paired with one rule ID. Multiple findings from one rule on the same fixture, such as several missing mitigations under R005, count as a single positive for the rule-level metric. Compare local Python-rule findings, pre-validation AI claims, and accepted AI claims combined with local findings on the same fixture set. Classify each case as a true positive, false positive, false negative, or true negative. Calculate precision as TP ÷ (TP + FP), recall as TP ÷ (TP + FN), and F1 as 2 × precision × recall ÷ (precision + recall). Label a zero-denominator metric undefined and record the files, matched scope, and elapsed time. A partial diagnostic verifies facts about PE or ELF headers and stays outside the full experiment.

Purpose-built variants evaluate the selected patterns and negative controls. The measured metrics apply to those labeled samples and the tool versions used. Refer to `DEVELOPMENT_STATUS.md` for the installation and integration status and to the dashboard for any computed experiment results.

## PHP source analysis tests

The secondary PHP workflow uses Semgrep CE and four local project rules. It matches credential literals and deprecated hashing in named security contexts. It also tracks request data flowing into HTML output or SQL query arguments within the same file. The application checks reported line numbers against the source, redacts recognized sensitive values, and uses the same finding and report views. The Semgrep worker uses the same offline isolation boundary as the binary workers. The real scan test requires `./setup.sh --php`. [Semgrep taint analysis](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode)
