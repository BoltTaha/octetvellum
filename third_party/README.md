# Third-party components

`setup.sh` installs project-local tools in `.tools/` and checks the pinned release hashes before extracting Ghidra and Temurin. The upstream installations and source checkouts retain their original license files and notices. The repository contains no redistributed Ghidra, JDK, or REA binary.

| Component | Pinned release | Upstream license information |
| --- | --- | --- |
| Ghidra | 12.2 | [Apache License 2.0 and component notices](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/LICENSE) |
| Reverse Engineer Anything | 6.10.1 | [MIT license](https://github.com/morluto/rea/blob/rea-agents-6.10.1/LICENSE) and upstream third-party notices |
| Eclipse Temurin JDK | 25.0.5.1+2, Linux x86-64 | [Upstream release with license files in the distribution](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2) |
| JADX headless engine | 0.7.1, SHA-256 `6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75` | [Pinned distribution and source notices](https://github.com/1013503897/jadx-headless-mcp/tree/v0.7.1) |

See Ghidra’s [release notes](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build), [Java requirements](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/GhidraDocs/GettingStarted.md), and [security advisories](https://github.com/NationalSecurityAgency/ghidra/security/advisories). Version 12.2 is the published fix for advisories addressing archive handling, startup cleanup, and debugger integration. Analyze only authorized PE/ELF samples in a private job workspace and keep Ghidra current.

The classroom AI workflow exposes a single, argument-free MCP tool per fresh Codex session. For EXEs, the broker uses REA's Ghidra provider and returns bounded numeric addresses and counts. For APKs, the broker uses REA's JADX provider and returns the verified class count. The downloaded demo APKs are upstream assets for inspection. Appium ApiDemos v6.0.18 has [Apache 2.0 license information](https://github.com/appium/android-apidemos/blob/3e716ee04ef3390284bfab761e28da8c15c08143/LICENSE). OWASP Java Playground 1.1 comes from its [official project release](https://github.com/OWASP/MASTG-Hacking-Playground/releases/tag/1.1). [REA installation guide](https://github.com/morluto/rea/blob/main/docs/getting-started/installation.md) · [REA MCP contracts](https://github.com/morluto/rea/blob/main/docs/reference/mcp-contracts.md)
## Optional Android fixtures

| Fixture | Upstream source and license |
| --- | --- |
| `samples/downloads/ApiDemos-debug.apk` | Appium contributors. [v6.0.18 release](https://github.com/appium/android-apidemos/releases/tag/v6.0.18) · [v6.0.18 source](https://github.com/appium/android-apidemos/tree/v6.0.18) · [Apache-2.0 license](licenses/Appium-ApiDemos-LICENSE.txt) |
| `samples/downloads/owasp-playground.apk` | OWASP MASTG Android Java Playground. [1.1 release](https://github.com/OWASP/MASTG-Hacking-Playground/releases/tag/1.1) · [Corresponding source and build files](https://github.com/OWASP/MASTG-Hacking-Playground/tree/1.1/Android/MSTG-Android-Java-App) · [GPL-3.0 license](licenses/OWASP-Playground-LICENSE.txt) |
