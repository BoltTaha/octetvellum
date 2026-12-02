import json

import pytest

from engines.apk import CODE_RULES, MAX_CODE_FINDINGS_PER_RULE, _source_evidence
from reporting.rule_evidence import finding_excerpt, rule_coverage
from security.apk_code_checks import inspect_recovered_code
from test_apk import apk_bytes
from workflow import analyze


@pytest.mark.parametrize(("rule", "snippet", "quiet"), [
    ("APK007",
     'new java.net.URL("http://example.invalid/classroom").openConnection();',
     'new java.net.URL("https://example.invalid/classroom").openConnection();'),
    ("APK008",
     'class Fixture implements javax.net.ssl.HostnameVerifier { '
     'public boolean verify(String name, javax.net.ssl.SSLSession session) { return true; } }',
     'class Fixture implements javax.net.ssl.HostnameVerifier { '
     'public boolean verify(String name, javax.net.ssl.SSLSession session) { return checked(name, session); } }'),
    ("APK009",
     'new javax.crypto.spec.SecretKeySpec("classroom-fixture".getBytes(), "AES");',
     'new javax.crypto.spec.SecretKeySpec(bytesFromStore, "AES");'),
    ("APK010",
     'android.util.Log.d("Classroom", "user=" + email);',
     'android.util.Log.d("Classroom", "classroom message");'),
    ("APK011",
     'void demo(android.database.sqlite.SQLiteDatabase db) { db.rawQuery("SELECT * FROM items " + clause, args); }',
     'void demo(android.database.sqlite.SQLiteDatabase db) { db.rawQuery("SELECT * FROM items WHERE id = ?", args); }'),
    ("APK012",
     'void demo(android.webkit.WebView browser) {\n'
     'browser.addJavascriptInterface(bridge, name);\n browser.loadUrl("https://example.invalid/");\n}',
     'void demo(android.webkit.WebView browser) {\n'
     'browser.addJavascriptInterface(bridge, name);\n browser.loadUrl("file:///android_asset/index.html");\n}'),
    ("APK013", 'javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");',
     'javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");'),
    ("APK014", 'int resetToken = new java.util.Random().nextInt();',
     'int resetToken = new java.security.SecureRandom().nextInt();'),
])
def test_code_rules_use_specific_evidence(rule, snippet, quiet):
    matches, _, _ = inspect_recovered_code(snippet)
    assert [item.rule for item in matches] == [rule]
    assert not inspect_recovered_code(quiet)[0]
    assert not inspect_recovered_code(f"/*\n{snippet}\n*/")[0]


def test_additional_code_contexts():
    snippet = """
import javax.net.ssl.X509TrustManager;
import okhttp3.Request;
import java.util.Random;
class Fixture implements X509TrustManager {
    int animation = new Random().nextInt();
    void request() { new Request.Builder().url("http://example.invalid/"); }
    public void checkServerTrusted(X509Certificate[] chain, String type) {
        // fixture has no certificate check
    }
    void separate(android.webkit.WebView first, android.webkit.WebView second) {
        first.addJavascriptInterface(bridge, name);
        second.loadUrl("https://example.invalid/");
    }
}
"""
    matches, sanitized, _ = inspect_recovered_code(snippet)
    assert {match.rule for match in matches} == {"APK007", "APK008"}
    assert "http://example.invalid" not in sanitized
    assert not inspect_recovered_code('String s = "javax.crypto.Cipher.getInstance(\\"DES\\")";')[0]
    assert not inspect_recovered_code('Cipher.getInstance("DES");')[0]
    assert not inspect_recovered_code('class Fixture implements javax.net.ssl.HostnameVerifier {'
                                      ' public boolean verify(int unrelated) { return true; } }')[0]
    matches, clean, _ = inspect_recovered_code('void demo(android.webkit.WebView view) {'
                                              ' view.loadUrl("http://example.invalid/"); }')
    assert [match.rule for match in matches] == ["APK007"]
    assert "http://[redacted]" in clean
    assert not inspect_recovered_code('javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");')[0]
    assert not inspect_recovered_code('other.execSQL("SELECT fixture " + term);')[0]
    assert not inspect_recovered_code('int other = new java.util.Random().nextInt();')[0]


def test_redacts_key_before_export_and_reports_source_line(tmp_path, monkeypatch):
    source = '''class Classroom {
        void demo() {
            new javax.crypto.spec.SecretKeySpec(
                "classroom-fixture".getBytes(), "AES");
            String copy = "classroom-fixture";
        }
    }'''
    monkeypatch.setattr("engines.apk.decompile_apk", lambda *args, **kwargs: (
        [{"name": "classroom.Example", "code": source}], {"omitted": 0, "errors": 0},
    ))
    path = tmp_path / "classroom.apk"
    path.write_bytes(apk_bytes(risky=False))
    result = analyze(path)
    assert result["complete"]
    assert "classroom-fixture" not in json.dumps(result)
    finding, = result["findings"]
    assert finding["rule_id"] == "APK009"
    assert finding["evidence"][0]["line"] == 3
    assert finding_excerpt(result, finding)[2] == "java"
    rows = {row["Rule"]: row for row in rule_coverage(result)}
    assert rows["APK009"]["Findings"] == 1
    assert set(result["evidence"]["code_rules"]) == set(CODE_RULES)
    del result["evidence"]["code_rules"]
    rows = {row["Rule"]: row for row in rule_coverage(result)}
    assert rows["APK007"]["Coverage"] == "Not evaluated"


def test_masking_and_other_rules_continue_after_per_rule_limit():
    snippet = '\n'.join(
        f'new javax.crypto.spec.SecretKeySpec("classroom-fixture-{i}".getBytes(), "AES");'
        for i in range(MAX_CODE_FINDINGS_PER_RULE + 1)
    )
    classes = [{"name": "classroom.Example", "code": snippet + '\njavax.crypto.Cipher.getInstance("DES");'}]
    _, findings = _source_evidence(classes, [])
    assert sum(f["rule_id"] == "APK009" for f in findings) == MAX_CODE_FINDINGS_PER_RULE
    assert any(f["rule_id"] == "APK013" for f in findings)
    assert "classroom-fixture" not in classes[0]["code"]

    _, sanitized, _ = inspect_recovered_code(
        'new javax.crypto.spec.SecretKeySpec(new byte[]{1, 2, 3}, "AES");'
    )
    assert "1, 2, 3" not in sanitized
