# OctetVellum viva guide

## Opening explanation

“OctetVellum studies Windows EXEs and Android APKs without executing them. For EXEs we extract instructions, calls, strings, and hardening features, then apply six Python rules. Our validator checks optional Codex claims against that evidence. For APKs we read the compiled manifest to show declared permissions, components, and selected security settings.”

## Classroom demonstration

1. Open the dashboard with `./run.sh` and show the engine statuses. Run the classroom files in advance so their evidence is already in **Saved Runs**.
2. Open the saved `vulnerable.exe` run. Show the file hash, imports and mitigations. Open Ghidra evidence for `verify_password` and show the string cross-reference and comparison call.
3. Open the findings. Explain why the unbounded copy is a potential issue and inspect its confidence and limitations. The sample passes a fixed short label to demonstrate a static warning.
4. Compare the corrected Windows artifact. Show the ASLR change and the residual CFG finding.
5. When AI prerequisites are verified, run **AI-assisted analysis** on the classroom fixture after explicit consent. Show the raw claims, the independent validation results, and any unsupported evidence. Display measured comparisons only if all runs completed successfully.
6. Open the saved OWASP educational APK and show the Android permissions, exported components and recovered Java-like classes. Compare a manifest declaration with a class and line that references a permission. Explain that static references cannot establish runtime grants or use. For the Appium sample, demonstrate the standalone REA checkbox or the consented AI review.
7. Export the PDF and JSON and match their SHA-256 to the metadata panel. The exported vulnerable EXE assessment is also available in `docs/demo/`. Use **Evaluation** to show the historical EXE and ELF benchmark, which predates APK support.

## Likely questions

**Why is this an Information Security project?** It connects program artifacts to defensive findings. It can show a candidate credential in authentication context, security-sensitive use of weak primitives, and missing compiler hardening. Its reports preserve evidence and remediation for review.

**What does Ghidra provide?** Ghidra loads a supported binary, disassembles machine instructions, recovers functions and references, builds program-flow information, and creates C-like pseudocode. In our project a Java headless script turns selected results into bounded structured evidence.

**What is the difference between assembly and decompiled code?** Assembly corresponds to instructions at particular addresses. Decompiled code combines instructions into a readable approximation with inferred types and structures. Original variable names and source layout often disappear during compilation.

**What do REA and MCP contribute?** REA provides a common reverse-engineering tool interface. MCP is the protocol used to discover and invoke those tools. A fixed local broker exposes only one static procedure inventory for the staged classroom fixture through REA's Ghidra provider.

**What does Codex contribute?** Codex reviews redacted static evidence and returns structured proposals with rule IDs and evidence IDs. The application uses an existing ChatGPT-authenticated CLI session for each consenting classroom run.

**What did you implement yourselves?** The project code stages untrusted files, parses PE and ELF metadata, exports structured Ghidra evidence, applies six rules, checks model claims against that evidence, prioritizes findings, and generates the dashboard, reports, and evaluation. Comparative fixtures provide positive and negative test cases.

**How does local mode work without AI?** The bounded binary parser and networkless Ghidra worker extract technical facts. Python code applies rules and generates the analysis record, PDF, and JSON. No model is involved in those steps.

**How does the independent validator reduce false positives?** It resolves every cited ID against local extract results and recomputes each rule’s context. If an address is irrelevant, or a single import is the entire claim, it may reject the proposal or leave the case for manual review. A `rand` call in a dice helper illustrates why context matters.

**Does an unsafe function import prove a buffer overflow?** An import shows availability. A call gives stronger evidence of use. Static context about destination capacity and source origin helps determine whether the case warrants review. Demonstrating a reachable overflow would require evidence beyond these static checks.

**Why are there still findings in the corrected Windows PE?** The corrected sample builds with ASLR, high-entropy support, and NX enabled. Windows Control Flow Guard requires separate compiler and linker support. The remaining CFG finding reports that specific artifact property.

**What is the difference between severity and confidence?** Severity rates the possible consequence. Confidence rates how strongly the available evidence supports the conclusion. The classroom prioritization score also considers evidence strength and potential impact.

**How is detection accuracy measured?** Ground truth labels each rule as present or absent for each fixture. Local, raw AI, and combined validated outputs are compared on the same labeled artifacts. We report true positives, false positives, false negatives, precision, recall, F1, and processing time when each run completes. The resulting figures describe the labeled fixture set.

**What are the practical limitations?** Optimized or stripped binaries can remove names and useful cross-references. Heuristics can miss indirect calls or novel contexts, and the tool cannot decide exploitability from this evidence. AI review requires Ghidra, the REA provider, an authenticated and reachable Codex account, and classroom consent. The progress ledger distinguishes verified results and environment blockers.
