"""Run narrowly scoped defensive rules against static binary evidence."""

import re
from collections import defaultdict
from collections.abc import Iterator

from .redaction import LAB_CREDENTIAL, SENSITIVE_LITERAL, is_placeholder, redact_analysis
from .risk_assessment import risk_score

OBSERVATION = "Evidence-supported observation"
POTENTIAL = "Potential vulnerability"
REVIEW = "Requires manual review"
UNSUPPORTED = "Unsupported AI claim"

# Titles and remediation apply to the evidence patterns, independently of their source.
RULES = {
    "R001": (
        "Hardcoded credential pattern", "CWE-798", "high", "high",
        "Load credentials from an access-controlled secret store. Rotate any exposed value.",
        "A literal and references establish static context. They do not establish runtime authorization or live credentials.",
    ),
    "R002": (
        "Potential unsafe memory handling", "CWE-120", "high", "high",
        "Validate input length and use an API that takes the destination capacity.",
        "Decompiler types and argument recovery are approximate. Interprocedural bounds, runtime reachability and exploitability were not examined.",
    ),
    "R003": (
        "Weak cryptography", "CWE-327", "medium", "high",
        "Use a modern purpose-appropriate primitive. For password storage, use a password hashing algorithm such as Argon2id.",
        "Calls and naming can suggest security use. Symbols may misdescribe algorithms, and protocol behavior is not established.",
    ),
    "R004": (
        "Insecure random number generation", "CWE-338", "medium", "high",
        "Generate secrets with an operating-system cryptographically secure random source.",
        "Static calls and naming indicate intent. This check does not measure entropy or nonce reuse.",
    ),
    "R005": (
        "Missing binary mitigation", None, "low", "medium",
        "Enable the applicable compiler and linker hardening options and verify the artifact after rebuilding.",
        "An absent metadata flag is a hardening observation. Runtime enforcement can depend on the OS and loader.",
    ),
    "R006": (
        "Embedded sensitive information pattern", "CWE-200", "medium", "medium",
        "Remove sensitive data from build inputs and diagnostics. Rotate credentials if their values were exposed.",
        "The check matches selected labeled patterns. It does not confirm sensitivity, authenticity or external exposure.",
    ),
    "R007": (
        "Writable and executable Windows section", None, "low", "medium",
        "Review linker section permissions. Keep executable code read-only and writable data non-executable where possible.",
        "This checks permissions requested by the PE headers. It does not measure runtime page protection or establish an exploit.",
    ),
}

_COMPARE = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "wcscmp", "wcsncmp", "memcmp"}
_UNBOUNDED = {"strcpy", "strcat", "wcscpy", "wcscat", "sprintf", "vsprintf", "gets"}
_RANDOM = {"rand", "random", "drand48", "lrand48", "mrand48", "rand_r"}
_WEAK_CRYPTO = {
    "md4", "md4_init", "md4_update", "md4_final", "evp_md4",
    "md5", "md5_init", "md5_update", "md5_final", "evp_md5",
    "sha1", "sha1_init", "sha1_update", "sha1_final", "evp_sha1",
    "des_ecb_encrypt", "des_ncbc_encrypt", "evp_des_ecb", "evp_des_cbc",
    "rc4", "rc4_set_key", "evp_rc4",
}
_BENIGN_PURPOSE = re.compile(
    r"checksum|animation|dice|fixture_format|display|sprite|cache[_]?key|color|roll[_]?dice|game|shuffle",
    re.I,
)
_AUTH_PURPOSE = re.compile(r"auth|credential|login|passwd|password|session[_]?token|access[_]?token", re.I)
_CRYPTO_PURPOSE = re.compile(
    r"auth|credential|login|passwd|password|token|signatur|sign_(?:data|request)|encrypt|hmac",
    re.I,
)
_RNG_PURPOSE = re.compile(
    r"token|creat(?:e|ing)[_]?(?:key|secret)|generat(?:e|ing)[_]?(?:key|secret)|"
    r"session[_]?(?:id|key|secret)|nonce|passwd|password|cryptographic",
    re.I,
)
_PRIVATE_PURPOSE = re.compile(r"private|personal|internal|debug|diagnostic|trace|log|telemetry", re.I)
_ARRAY = re.compile(
    r"\b(?:char|wchar_t|byte|undefined[1248])\s+([a-zA-Z_]\w*)\s*\[\s*(\d+)\s*\]\s*;"
)
_INPUT = re.compile(r"\b(?:param_\d+|argv|user_?input|input_?data|source|src|input)\b")
_CONSTANT_STRING = re.compile(r'"([^"\\]*)"')
_STRING_EXPRESSION = re.compile(r'"(?:[^"\\]|\\.)*"')
_HARDENING = {
    "nx": "Non-executable stack or data (NX/DEP)",
    "pie": "Position-independent executable (PIE)",
    "relro": "Relocation read-only protection (RELRO)",
    "full_relro": "Full relocation read-only protection (Full RELRO)",
    "stack_canary": "Stack canary",
    "aslr": "Address space layout randomization compatibility (ASLR)",
    "high_entropy_va": "High-entropy address randomization compatibility",
    "cfg": "Windows Control Flow Guard",
    "safe_seh": "Safe structured exception handling (SafeSEH)",
}


def _key(value: object) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", str(value).strip())[:50].lower()


def _call_name(value: str | None) -> str:
    # Imported decorated names and PLT symbols use a variety of prefixes/suffixes.
    return (value or "").strip().lower().removeprefix("__imp_").lstrip("_").split("@", 1)[0]


def _reference(identifier: str, kind: str, detail: str, function: dict | None = None) -> dict:
    ref = {"id": identifier, "kind": kind, "detail": detail}
    if function:
        ref.update(function=function["entry"], function_name=function["name"])
    return ref


def _function_ref(function: dict) -> dict:
    return _reference(
        f"function:{_key(function['entry'])}",
        "function",
        f"{function['name']} at {function['entry']}",
        function,
    )


def _call_ref(function: dict, call: dict) -> dict:
    call_site = _key(call["site"])
    destination = call.get("target") or "unresolved"
    target = call.get("name") or f"an unresolved target ({destination})"
    return _reference(
        f"call:{_key(function['entry'])}:{call_site}:{_key(destination)}",
        "call",
        f"{function['name']} calls {target} at {call['site']}",
        function,
    )


def _string_ref(string: dict) -> dict:
    return _reference(
        f"string:{_key(string['address'])}", "string", f"{string['address']} contains {string['text'][:240]}"
    )


def _xref_ref(string: dict, xref: dict, function: dict) -> dict:
    return _reference(
        f"xref:{_key(string['address'])}:{_key(xref['from'])}",
        "string reference",
        f"{function['name']} references the literal at {string['address']} from {xref['from']}",
        function,
    )


def _mitigation_ref(name: str, state: str) -> dict:
    return _reference(f"mitigation:{name}", "mitigation", f"{_HARDENING[name]}: {state}")


def _metadata(evidence: dict) -> dict:
    return evidence.get("metadata", evidence)


def _missing_mitigations(evidence: dict) -> Iterator[str]:
    states = _metadata(evidence).get("mitigations", {})
    for name in _HARDENING:
        if states.get(name) == "missing" and not (name == "full_relro" and states.get("relro") == "missing"):
            yield name


def _writable_executable_sections(evidence: dict) -> Iterator[dict]:
    metadata = _metadata(evidence)
    if metadata.get("format") != "PE":
        return
    for section in metadata.get("sections", []):
        if section.get("size") and {"W", "X"} <= set(section.get("flags", "")):
            address = section["address"]
            ref = _reference(f"section:{_key(address)}", "section", f"{section['name']} at {address} is flagged writable and executable.")
            yield dict(ref, location=f"PE section {section['name']} at {address}")


def _function_strings(evidence: dict) -> dict[str, list[tuple[dict, dict]]]:
    linked = defaultdict(list)
    for string in evidence.get("strings", []):
        for xref in string.get("references", []):
            if xref.get("entry") and xref.get("from"):
                linked[_key(xref["entry"])].append((string, xref))
    return linked


def ai_evidence_index(evidence: dict) -> dict[str, dict]:
    """Return independently extracted addresses that AI claims may cite."""
    refs = []
    functions = {_key(fn["entry"]): fn for fn in evidence.get("functions", [])}
    for function in functions.values():
        refs.append(_function_ref(function))
        refs.extend(_call_ref(function, call) for call in function.get("calls", []))
    for string in evidence.get("strings", []):
        refs.append(_string_ref(string))
        for xref in string.get("references", []):
            function = functions.get(_key(xref.get("entry", "")))
            if function and xref.get("from"):
                refs.append(_xref_ref(string, xref, function))
    for name, state in _metadata(evidence).get("mitigations", {}).items():
        if name in _HARDENING and state in {"present", "missing", "unavailable"}:
            refs.append(_mitigation_ref(name, state))
    refs.extend(_writable_executable_sections(evidence))
    sanitized = redact_analysis(refs)
    # IDs encode fixed prefixes and locations. Preserve them for exact evidence matching.
    return {ref["id"]: dict(clean, id=ref["id"]) for ref, clean in zip(refs, sanitized, strict=True)}


def _finding(
    rule_id: str,
    target: str,
    evidence: list[dict],
    explanation: str,
    *,
    classification: str = POTENTIAL,
    confidence: str = "medium",
    strength: str = "moderate",
    severity: str | None = None,
) -> dict:
    title, cwe, default_severity, impact, remediation, limitations = RULES[rule_id]
    severity = severity or default_severity
    return {
        "rule_id": rule_id,
        "title": title,
        "cwe": cwe,
        "severity": severity,
        "confidence": confidence,
        "classification": classification,
        "source": "Local rule",
        "target": target,
        "evidence": evidence,
        "evidence_strength": strength,
        "impact": impact,
        "explanation": explanation,
        "remediation": remediation,
        "limitations": limitations,
        "risk_score": risk_score(severity, confidence, strength, impact),
    }


def _has_match(pattern: re.Pattern, text: str) -> bool:
    match = pattern.search(text)
    return bool(match and not is_placeholder(match["value"]))


def _credential_findings(function: dict, strings: list[tuple[dict, dict]], include_review: bool):
    compares = [call for call in function.get("calls", []) if _call_name(call.get("name")) in _COMPARE]
    authentication = _AUTH_PURPOSE.search(function["name"])
    if not authentication:
        return
    for string, xref in strings:
        if not _has_match(LAB_CREDENTIAL, string["text"]):
            continue
        refs = [_string_ref(string), _xref_ref(string, xref, function)]
        if compares:
            # The string is referenced in this function. A nearby call supports authentication
            # context but does not show argument flow.
            refs.append(_call_ref(function, compares[0]))
            comparison = _call_name(compares[0]["name"])
            direct = len(compares) == 1 and any(
                f'"{string["text"]}"' == argument
                for arguments in _call_arguments(function.get("pseudocode") or "", comparison)
                for argument in arguments
            )
            context = (
                "The decompiler places the referenced credential-labeled literal directly in the comparison arguments."
                if direct else
                "A credential-labeled literal has a reference inside an authentication-named function "
                "with a statically resolved comparison call."
            )
            yield _finding(
                "R001", refs[0]["id"], refs, context,
                confidence="high" if direct else "medium",
                strength="strong" if direct else "moderate",
            )
        elif include_review:
            yield _finding(
                "R001", refs[0]["id"], refs,
                "An authentication-named function references a credential-labeled literal. Review how the value is used.",
                classification=REVIEW, confidence="low", strength="weak",
            )


def _call_arguments(pseudocode: str, name: str) -> Iterator[list[str]]:
    """Extract the visible arguments of simple decompiler call expressions."""
    pattern = re.compile(rf"(?<![\w.])_*{re.escape(name)}\s*\(", re.I)
    for match in pattern.finditer(pseudocode):
        args = []
        depth = 0
        quote = ""
        escaped = False
        start = match.end()
        for index in range(start, len(pseudocode)):
            char = pseudocode[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = ""
            elif char in '"\'':
                quote = char
            elif char == ")" and depth == 0:
                args.append(pseudocode[start:index].strip())
                yield args
                break
            elif char == "," and depth == 0:
                args.append(pseudocode[start:index].strip())
                start = index + 1
            elif char in "([":
                depth += 1
            elif char in ")]":
                depth -= 1


def _stack_copy_context(function: dict, name: str) -> str:
    code = function.get("pseudocode") or ""
    arrays = {var: int(size) for var, size in _ARRAY.findall(code) if len(size) < 10}
    expressions = list(_call_arguments(code, name))
    direct_calls = sum(_call_name(call.get("name")) == name for call in function.get("calls", []))
    if len(expressions) != 1 or direct_calls != 1:
        return "uncertain"
    args = expressions[0]
    destination = args[0].removeprefix("&").removesuffix("[0]").strip()
    if destination not in arrays:
        return "uncertain"
    if name == "gets":
        return "input"
    if len(args) < 2:
        return "uncertain"
    source = args[1]
    constant = _CONSTANT_STRING.fullmatch(source)
    if name in {"strcpy", "wcscpy"} and constant and len(constant[1]) + 1 <= arrays[destination]:
        return "bounded constant"
    if re.fullmatch(r"[A-Za-z_]\w*", source):
        assignments = re.findall(rf"\b{re.escape(source)}\s*=\s*([^;]+);", code)
        source += " " + " ".join(assignments)
    length_check = re.search(r"\bif\s*\(", code) and re.search(r"\b(?:strlen|strnlen|wcslen)\s*\(", code)
    if _INPUT.search(_STRING_EXPRESSION.sub("", source)) and not length_check:
        return "input"
    return "uncertain"


def _memory_findings(function: dict, call: dict, name: str):
    if _call_name(function["name"]) == name:
        return
    context = _stack_copy_context(function, name)
    if context == "bounded constant":
        return
    refs = [_call_ref(function, call), _function_ref(function)]
    if context == "input":
        yield _finding(
            "R002", refs[0]["id"], refs,
            "The decompiler shows an unbounded operation on a fixed-size local array with input "
            "from outside the local array. Review validation at the caller and bounds on this path.",
        )
    else:
        yield _finding(
            "R002", refs[0]["id"], refs,
            "A statically resolved call uses a routine without a destination-size parameter. Review the destination "
            "capacity and the actual source length.",
            classification=REVIEW, confidence="low", strength="weak",
        )


def _purpose_findings(function: dict, call: dict, name: str, include_review: bool):
    if _call_name(function["name"]) == name or _BENIGN_PURPOSE.search(function["name"]):
        return
    if name in _WEAK_CRYPTO:
        rule_id, purpose = "R003", _CRYPTO_PURPOSE
        description = "A statically resolved call to a deprecated cryptographic primitive"
    elif name in _RANDOM:
        rule_id, purpose = "R004", _RNG_PURPOSE
        description = "A statically resolved call to a non-cryptographic pseudorandom generator"
    else:
        return
    refs = [_call_ref(function, call), _function_ref(function)]
    if purpose.search(function["name"]):
        yield _finding(
            rule_id, refs[0]["id"], refs,
            f"{description} appears in a function whose name suggests a security-sensitive role.",
        )
    elif include_review:
        yield _finding(
            rule_id, refs[0]["id"], refs,
            f"{description} has a proven caller. Its security relevance requires review.",
            classification=REVIEW, confidence="low", strength="weak",
        )


def _sensitive_findings(function: dict, strings: list[tuple[dict, dict]]):
    for string, xref in strings:
        text = string["text"]
        match = SENSITIVE_LITERAL.search(text)
        if not match or is_placeholder(match["value"]):
            continue
        label = text[match.start():match.start("value")]
        generic_email = re.fullmatch(r"(?i)email\s*[:=]\s*[\x22\x27]?", label)
        if generic_email and not _PRIVATE_PURPOSE.search(function["name"]):
            continue
        refs = [_string_ref(string), _xref_ref(string, xref, function)]
        yield _finding(
            "R006", refs[0]["id"], refs,
            "The binary contains a labeled sensitive-data pattern referenced by code. Its value is redacted.",
            classification=OBSERVATION, confidence="medium", strength="moderate",
        )


def _candidates(evidence: dict, *, include_review: bool = False) -> Iterator[dict]:
    linked = _function_strings(evidence)
    for function in evidence.get("functions", []):
        strings = linked.get(_key(function["entry"]), [])
        yield from _credential_findings(function, strings, include_review)
        yield from _sensitive_findings(function, strings)
        for call in function.get("calls", []):
            name = _call_name(call.get("name"))
            if name in _UNBOUNDED:
                yield from _memory_findings(function, call, name)
            yield from _purpose_findings(function, call, name, include_review)
    for name in _missing_mitigations(evidence):
        ref = _mitigation_ref(name, "missing")
        yield _finding(
            "R005", ref["id"], [ref],
            "The applicable file metadata does not enable this mitigation.",
            classification=OBSERVATION, severity="medium" if name in {"nx", "aslr", "pie"} else "low",
            confidence="high", strength="strong",
        )
    for ref in _writable_executable_sections(evidence):
        yield _finding(
            "R007", ref["id"], [ref],
            "The Windows file describes a memory region that can be written to and run as code.",
            classification=OBSERVATION, confidence="high", strength="strong",
        )


def run_rules(evidence: dict) -> list[dict]:
    """Identify and deduplicate independently supported defensive observations."""
    unique = {}
    for candidate in _candidates(evidence):
        key = candidate["rule_id"], candidate["target"]
        unique.setdefault(key, candidate)
    return redact_analysis(list(unique.values()))
