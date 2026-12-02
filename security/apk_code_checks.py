"""Bounded evidence checks for Java-like text recovered from an Android APK."""

from bisect import bisect_right
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class CodeRule:
    title: str
    explanation: str
    remediation: str
    cwe: str
    confidence: str = "medium"


CODE_CHECKS = {
    "APK007": CodeRule(
        "HTTP URL in a network call",
        "Recovered code passes an unencrypted HTTP URL to a network API. Check what data the request would carry.",
        "Use HTTPS for app requests and verify the packaged network policy.", "CWE-319",
    ),
    "APK008": CodeRule(
        "Server identity check may be bypassed",
        "A recovered TLS helper has an empty server certificate check or always accepts the hostname.",
        "Use the platform's certificate and hostname validation.", "CWE-295",
    ),
    "APK009": CodeRule(
        "Fixed encryption key in app code",
        "Recovered code builds an encryption key from a fixed value packaged in the APK. The value is redacted.",
        "Generate or provision keys securely and store device keys in Android Keystore.", "CWE-321",
    ),
    "APK010": CodeRule(
        "Potentially sensitive data sent to Android logs",
        "An Android log call includes a variable named like a password, token, or personal identifier.",
        "Keep credentials and personal data out of logs. Check the value and whether the log ships in release builds.", "CWE-532", "low",
    ),
    "APK011": CodeRule(
        "SQLite query built using a variable",
        "Recovered code adds a variable directly to SQL text. Review where the value comes from.",
        "Use SQL parameters for values and allowlist any dynamic table or column names.", "CWE-89", "low",
    ),
    "APK012": CodeRule(
        "WebView bridge alongside a remote page",
        "The same WebView registers a JavaScript bridge and loads a remote page in one recovered block.",
        "Keep Android bridges limited to trusted content and restrict navigation to approved origins.", "CWE-749", "low",
    ),
    "APK013": CodeRule(
        "Risky cipher or encryption mode",
        "A cipher request explicitly uses DES, Triple DES, RC4, or ECB mode with a symmetric cipher.",
        "Review what is encrypted and switch to an appropriate modern authenticated encryption scheme.", "CWE-327",
    ),
    "APK014": CodeRule(
        "Regular random generator used for a token-like value",
        "Recovered code assigns output from an ordinary random generator to a token-like variable.",
        "Use SecureRandom when a value needs to be difficult to guess.", "CWE-338", "low",
    ),
}


@dataclass(frozen=True)
class CodeMatch:
    rule: str
    line: int
    related_line: int | None = None


_ID = r"[A-Za-z_$][\w$]*"
_STRING = r'"(?:\\[^\r\n]|[^"\\\r\n])*"'
_TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|' + _STRING + r"|'(?:\\[^\r\n]|[^'\\\r\n])*'")
_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w.]+)[ \t]*;", re.M)
_SENSITIVE_NAME = re.compile(
    r"password|passwd|accesstoken|authtoken|sessiontoken|refreshtoken|privatekey|apikey|secret|email|phone", re.I,
)
_LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")
_TOKEN_NAME = re.compile(r"token|nonce|sessionid|resetcode|otp", re.I)
_SYMMETRIC_CIPHERS = {"AES", "BLOWFISH", "CAMELLIA", "DES", "DESEDE", "RC2", "RC5", "SM4"}
_WEAK_CIPHERS = {"DES", "DESEDE", "RC4", "ARCFOUR"}


def _spaces(value):
    return "".join(char if _LINE_BREAK.fullmatch(char) else " " for char in value)


def _code_views(source):
    """Keep offsets and line numbers while masking comments and literal interiors."""
    clean, structure = [], []
    offset = 0
    for match in _TOKEN.finditer(source):
        clean.append(source[offset:match.start()])
        structure.append(source[offset:match.start()])
        token = match[0]
        masked = _spaces(token)
        clean.append(masked if token.startswith("/") else token)
        structure.append(masked)
        offset = match.end()
    clean.append(source[offset:])
    structure.append(source[offset:])
    return "".join(clean), "".join(structure)


def _type(imports, qualified):
    name = re.escape(qualified)
    return rf"(?:{name}|{qualified.rsplit('.', 1)[1]})" if qualified in imports else name


def _matches(pattern, clean, structure, *, flags=0):
    for match in re.finditer(pattern, clean, flags):
        # A signature printed as a string is data. It cannot be API evidence.
        if not structure[match.start()].isspace():
            yield match


def _blocks(structure):
    opens, parents, ends = [], {}, {}
    for match in re.finditer(r"[{}]", structure):
        offset = match.start()
        if match[0] == "{":
            parents[offset] = opens[-1] if opens else -1
            opens.append(offset)
        elif opens:
            ends[opens.pop()] = offset
    return parents, ends


def _block_at(offset, starts, parents, ends):
    index = bisect_right(starts, offset) - 1
    block = starts[index] if index >= 0 else -1
    while block >= 0 and ends.get(block, -1) < offset:
        block = parents[block]
    return block


def _receivers(structure, qualified_type):
    return set(re.findall(rf"(?<![\w.]){qualified_type}[ \t]+({_ID})(?=[ \t]*[,;)={{])", structure))


def _tls_matches(structure, imports, starts, parents, ends):
    certificate = r"(?:java\.security\.cert\.)?X509Certificate\s*\[\s*\]\s+" + _ID
    hostname = r"(?:java\.lang\.)?String\s+" + _ID
    session = r"(?:javax\.net\.ssl\.)?SSLSession\s+" + _ID
    signatures = (
        ("javax.net.ssl.X509TrustManager",
         rf"\bvoid\s+checkServerTrusted\s*\(\s*{certificate}\s*,\s*{hostname}\s*\)\s*(?:throws\s+[\w., \t]+)?\{{\s*}}"),
        ("javax.net.ssl.HostnameVerifier", rf"\bboolean\s+verify\s*\(\s*{hostname}\s*,\s*{session}\s*\)\s*\{{\s*return\s+true\s*;\s*}}"),
    )
    for qualified, signature in signatures:
        owner = _type(imports, qualified)
        definition = rf"\b(?:(?:implements\s+[^\{{;]{{0,240}})|(?:new\s+))(?<![\w.]){owner}\b[^\{{;]{{0,160}}\{{"
        for match in re.finditer(definition, structure):
            start = match.end() - 1
            if end := ends.get(start):
                for method in re.finditer(signature, structure[start + 1:end]):
                    offset = start + 1 + method.start()
                    if _block_at(offset, starts, parents, ends) == start:
                        yield offset

def _mask_values(source, replacements):
    chunks = []
    offset = 0
    for (start, end), replacement in sorted(replacements.items()):
        if start < offset:
            continue
        chunks.extend((source[offset:start], replacement, "\n" * len(_LINE_BREAK.findall(source[start:end]))))
        offset = end
    return "".join(chunks) + source[offset:]


def inspect_recovered_code(source):
    """Return precise static indicators and a copy with matched secrets masked."""
    clean, structure = _code_views(source)
    imports = set(_IMPORT.findall(structure))
    parents, ends = _blocks(structure)
    starts = list(parents)
    newlines = [match.end() - 1 for match in _LINE_BREAK.finditer(source)]
    findings = set()
    replacements = {}
    sensitive_values = set()

    def record(rule, offset, related=None):
        line = bisect_right(newlines, offset) + 1
        other = bisect_right(newlines, related) + 1 if related is not None else None
        findings.add(CodeMatch(rule, line, other))

    def hide(match, group, replacement, *, quoted=False):
        start, end = match.span(group)
        text = source[start:end]
        replacements[start, end] = replacement
        literal = text[1:-1] if quoted else text
        if len(literal) >= 5:
            sensitive_values.add(literal)

    url = _type(imports, "java.net.URL")
    request = _type(imports, "okhttp3.Request")
    webview = _type(imports, "android.webkit.WebView")
    view_names = _receivers(structure, webview)
    builders = _receivers(structure, request + r"\.Builder")
    http = r'(?P<url>"http://[A-Za-z0-9\[][^"\\\s]{0,999}")'
    network_calls = (
        rf'\bnew\s+{url}\s*\(\s*{http}\s*\)\s*\.\s*open(?:Connection|Stream)\s*\(',
        rf'\bnew\s+{request}\.Builder\s*\(\s*\)\s*\.\s*url\s*\(\s*{http}\s*\)',
        rf'(?<![\w.])(?P<view>{_ID})\.loadUrl\s*\(\s*{http}\s*[,)]',
        rf'(?<![\w.])(?P<builder>{_ID})\.url\s*\(\s*{http}\s*\)',
    )
    for pattern in network_calls:
        for match in _matches(pattern, clean, structure):
            groups = match.groupdict()
            if "view" in groups and groups["view"] not in view_names:
                continue
            if "builder" in groups and groups["builder"] not in builders:
                continue
            record("APK007", match.start())
            hide(match, "url", '"http://[redacted]"', quoted=True)

    for offset in _tls_matches(structure, imports, starts, parents, ends):
        record("APK008", offset)

    key_spec = _type(imports, "javax.crypto.spec.SecretKeySpec")
    byte = r"(?:-?\d{1,3}|0[xX][\da-fA-F]{1,2})"
    key_bytes = rf"new\s+byte\s*\[\s*\]\s*(?P<bytes>\{{\s*{byte}(?:\s*,\s*{byte}){{0,63}}\s*,?\s*\}})"
    key_text = rf"(?P<literal>{_STRING})\s*\.\s*getBytes\s*\([^()\n]{{0,120}}\)"
    for match in _matches(rf'\bnew\s+{key_spec}\s*\(\s*(?:{key_text}|{key_bytes})\s*,\s*"', clean, structure):
        record("APK009", match.start())
        if match["literal"] is not None:
            hide(match, "literal", '"[redacted]"', quoted=True)
        else:
            hide(match, "bytes", "{/* redacted */}")

    log = _type(imports, "android.util.Log")
    message = rf"(?:{_STRING}\s*\+\s*)?(?P<name>{_ID})"
    for match in _matches(rf"(?<![\w.]){log}\.[vdiwe]\s*\(\s*{_STRING}\s*,\s*{message}\s*(?=[+,)])", clean, structure):
        if _SENSITIVE_NAME.search(match["name"]):
            record("APK010", match.start())

    database = _type(imports, "android.database.sqlite.SQLiteDatabase")
    db_names = _receivers(structure, database)
    sql = r'"(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\s+(?:\\[^\r\n]|[^"\\\r\n])*"'
    for match in _matches(rf"(?<![\w.])(?P<receiver>{_ID})\.(?:rawQuery|execSQL)\s*\(\s*{sql}\s*\+\s*{_ID}\s*(?=[+,)])",
                          clean, structure, flags=re.I):
        if match["receiver"] in db_names:
            record("APK011", match.start())

    if view_names:
        remote_pages = {}
        for match in _matches(rf'(?<![\w.])(?P<view>{_ID})\.loadUrl\s*\(\s*"https?://[^"\\\s]{{1,1000}}"',
                              clean, structure):
            if match["view"] in view_names:
                block = _block_at(match.start(), starts, parents, ends)
                if block >= 0:
                    remote_pages.setdefault((block, match["view"]), match.start())
        for match in re.finditer(rf"(?<![\w.])(?P<view>{_ID})\.addJavascriptInterface\s*\(", structure):
            block = _block_at(match.start(), starts, parents, ends)
            page = remote_pages.get((block, match["view"]))
            if page is not None:
                record("APK012", match.start(), page)

    cipher = _type(imports, "javax.crypto.Cipher")
    for match in _matches(rf'(?<![\w.]){cipher}\.getInstance\s*\(\s*"(?P<transformation>[\w/-]{{1,80}})"', clean, structure):
        algorithm, _, modes = match["transformation"].upper().partition("/")
        if algorithm in _WEAK_CIPHERS or (algorithm in _SYMMETRIC_CIPHERS and modes.split("/")[0] == "ECB"):
            record("APK013", match.start())

    random = _type(imports, "java.util.Random")
    generator = rf"(?:new\s+{random}\s*\(\s*\)\s*\.\s*next(?:Int|Long|Double|Float)|(?:java\.lang\.)?Math\.random)"
    for match in re.finditer(rf"(?<![\w.=])(?P<name>{_ID})\s*=\s*{generator}\s*\(", structure):
        if _TOKEN_NAME.search(match["name"]):
            record("APK014", match.start())

    ordered = sorted(findings, key=lambda match: (match.line, match.rule, match.related_line or 0))
    return ordered, _mask_values(source, replacements), sensitive_values
