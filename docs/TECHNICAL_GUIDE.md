# Android analysis architecture

## Upload and inspection

`app.py` starts on **New Analysis** and accepts an APK up to 64 MiB. It previews the size and SHA-256. **Start analysis** stages the upload as a read-only file for a background job. `workflow.py` routes APK analysis and handles cancellation. `engines/apk.py` reads only bounded regular files, checks the ZIP structure, and decodes the Android manifest.

- **Manifest evidence** includes declared permissions, settings, exported components, and the package identity.
- **DEX evidence** comes from `engines/jadx_engine.py` and `engines/ExportAndroidSource.java`. They use JADX to reconstruct Java-like text in a network-isolated worker. `engines/isolation.py` configures the sandbox. The worker reads at most 16 DEX files totaling 48 MiB expanded.
- **Code coverage** reports discovered top-level classes, bodies saved, omissions, and decompiler errors. The exporter prioritizes manifest components and the app’s namespace, then saves at most 240 bodies and 2 million characters. Manifest inspection runs separately. When JADX cannot recover code, the app can still show partial manifest results.

## What the 14 checks observe

| Rule | Evidence checked |
| --- | --- |
| APK001 | An explicit app debugging declaration |
| APK002 | An explicit cleartext traffic setting when the rule applies |
| APK003 | An explicit backup setting |
| APK004 | An explicitly exported component lacking a caller permission declaration, with launcher and provider checks |
| APK005 | A deprecated digest API call in recovered Java-like code |
| APK006 | A recovered call explicitly enabling WebView debugging |
| APK007 | A literal HTTP URL passed to a supported Java URL, OkHttp request builder, or Android WebView call |
| APK008 | An empty server certificate check or a hostname verifier that always returns true |
| APK009 | A literal string or short byte array passed directly to a key constructor |
| APK010 | A credential- or personal-data-like variable name used as part of an Android log message |
| APK011 | A variable joined to SQL text in a recovered call on a typed SQLite database |
| APK012 | Remote page loading and bridge registration on the same WebView in one recovered block |
| APK013 | An explicit deprecated cipher or a symmetric cipher requested in ECB mode |
| APK014 | An ordinary random generator directly assigned to a token-like variable |

An observation ties to a manifest declaration or a recovered line. A declared permission records a request. Runtime grants and actual use require runtime evidence. The scanner does not verify that a reported behavior is reachable or exploitable. Native code and code omitted from recovery fall outside code-based checks.

The eight additional code rules are in `security/apk_code_checks.py`. They record class-and-line evidence from bounded patterns, such as a literal or a typed call. They do not trace values between methods. Matched key literals and HTTP URLs are masked in saved recovered code and findings. Up to eight examples of each code rule are saved. Older scans show newer rules as **Not evaluated** until rescanned.

[Android security guidance for each rule](../output/pdf/OctetVellum_Architecture.pdf)

## Optional review

The app allows AI review only for the pinned Appium APK after cloud consent. `engines/codex_engine.py` uses signed-in Codex CLI and one read-only inventory tool brokered by `engines/rea_engine.py`. REA returns a verified Android class count. Codex receives selected local summaries and evidence IDs. `workflow.py` retains a proposal only when the rule and evidence ID match an existing local observation. A separate bounded pass can explain those findings, using the local wording if the pass is unavailable.

## Reports and history

`run_history.py` saves redacted structured results to SQLite. The current UI exposes APK runs. `reporting/__init__.py` builds the overview PDF and JSON locally. `reporting/rule_evidence.py` adds technical excerpts and coverage, and `reporting/code_export.py` exports the saved code. `reporting/source_comparison.py` compares Eventora's compiled manifest and selected assets with a pinned source snapshot. A matching APK hash identifies the file analyzed. Source matches alone cannot establish the exact build revision.
