# Presentation and viva

## Demo

1. Attach an authorized APK and click **Start analysis** to run a local scan.
2. Show a requested permission, a declared component, and a recovered class.
3. Open an observation and point to the manifest or recovered line it cites.
4. Open **Security Report** and download the PDF. Reopen the result from **Saved Runs**.
5. For Eventora, show the **Eventora source** tab in **Comparison**. If you have the pinned Appium fixture and consent, demonstrate AI review separately.

## What to say

**Why 240 classes?** OctetVellum saves up to 240 selected class bodies. Two different apps can reach the same save limit. The total class count and omissions show the actual scope of code recovery. The manifest is read separately.

**What does an APK permission tell us?** The built manifest records a request. A class reference shows that the permission appears in the recovered code. Android decides runtime grants, and a static scan does not observe runtime behavior.

**Where does AI fit?** Local tools produce the evidence and findings. For the pinned Appium classroom APK, Codex can review selected evidence with consent. Its claims must link to a local rule and evidence ID. The PDF can include its explanatory wording.

**Why build this instead of just asking a chatbot?** OctetVellum can show the exact APK hash, the local evidence behind a finding, the rule that checked it, and which optional AI claims passed validation. The local workflow works offline and saves results for comparison. There is no comparative benchmark against chat products.

**What can JADX miss?** Compiler changes, obfuscation, class-export limits, dynamic code, and native libraries can all limit the result. For Eventora, the Flutter release compiles Dart into native code outside JADX's DEX view.
