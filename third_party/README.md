# Third-party components

- **Eclipse Temurin JDK 25** runs the Java exporter. Setup verifies the pinned archive checksum. [Temurin](https://adoptium.net/temurin/)
- **JADX headless MCP bridge 0.7.1** provides the JADX library used for Android DEX recovery. Setup verifies the pinned JAR checksum. [Bridge release](https://github.com/1013503897/jadx-headless-mcp/releases/tag/v0.7.1) · [JADX](https://github.com/skylot/jadx)
- **REA 6.10.1** is optional and provides a read-only inventory of the pinned classroom APK through the local MCP broker. [REA](https://github.com/morluto/rea)
- **Streamlit** and **Pycairo** provide the local dashboard and PDF renderer.
- **Appium ApiDemos** and **OWASP Java Playground** binaries are downloaded independently. Sample license notices are in [licenses](licenses/).
