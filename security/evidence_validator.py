"""Check model claims against independently extracted, rule-relevant evidence."""

import json
import re
from collections import defaultdict

from .redaction import known_sensitive_values, redact_analysis
from .rules import RULES, UNSUPPORTED, _candidates, ai_evidence_index

MAX_CLAIMS = 40
MAX_EVIDENCE = 8
MAX_RATIONALE = 400
MAX_ID_LENGTH = 180
_ID = re.compile(r"^(?:function|call|string|xref|mitigation|section|apk):[a-z0-9._:-]+$")

AI_OUTPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["claims"],
    "properties": {
        "claims": {
            "type": "array",
            "maxItems": MAX_CLAIMS,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["rule_id", "evidence_ids", "rationale"],
                "properties": {
                    "rule_id": {"type": "string", "enum": list(RULES)},
                    "evidence_ids": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_EVIDENCE,
                        "items": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LENGTH},
                    },
                    "rationale": {"type": "string", "minLength": 1, "maxLength": MAX_RATIONALE},
                },
            },
        }
    },
}


def parse_ai_output(payload: str, *, strict: bool = False, rules=RULES) -> list[dict]:
    """Parse the structured tool output envelope, with a small maximum input."""
    if len(payload) > 100_000:
        raise ValueError("AI output exceeds the structured output size limit.")
    try:
        result = json.loads(payload)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ValueError("AI session did not return valid structured JSON.") from error
    if not isinstance(result, dict) or set(result) != {"claims"}:
        raise ValueError("AI output must be an object containing exactly the claims array.")
    claims = result["claims"]
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise ValueError(f"AI output must include an array of up to {MAX_CLAIMS} claims.")
    if strict:
        for claim in claims:
            if error := _claim_error(claim, rules):
                raise ValueError(error)
    return claims


def _claim_error(claim: object, rules=RULES) -> str | None:
    if not isinstance(claim, dict) or set(claim) != {"rule_id", "evidence_ids", "rationale"}:
        return "The claim does not match the rule, evidence, and rationale schema."
    if not isinstance(claim["rule_id"], str) or claim["rule_id"] not in rules:
        return "The claim refers to an unknown rule."
    identifiers = claim["evidence_ids"]
    if not isinstance(identifiers, list) or not 1 <= len(identifiers) <= MAX_EVIDENCE:
        return "The claim does not contain an allowed number of evidence references."
    if any(
        not isinstance(ref, str) or len(ref) > MAX_ID_LENGTH or not _ID.fullmatch(ref)
        for ref in identifiers
    ):
        return "The claim contains an invalid evidence reference."
    if len(set(identifiers)) != len(identifiers):
        return "The claim repeats an evidence reference."
    rationale = claim["rationale"]
    if not isinstance(rationale, str) or len(rationale) > MAX_RATIONALE or not rationale.strip():
        return "The claim does not contain a valid rationale."
    return None


def _rejected(claim: object, reason: str, index: dict[str, dict]) -> dict:
    claim = claim if isinstance(claim, dict) else {}
    claimed_rule = claim.get("rule_id")
    rule_id = claimed_rule if isinstance(claimed_rule, str) and claimed_rule in RULES else ""
    title, cwe, severity = RULES[rule_id][:3] if rule_id else ("Invalid AI claim", None, "info")
    rationale = claim.get("rationale")
    identifiers = claim.get("evidence_ids")
    actual = []
    if isinstance(identifiers, list):
        actual = [index[ref] for ref in identifiers[:MAX_EVIDENCE] if isinstance(ref, str) and ref in index]
    return {
        "rule_id": rule_id,
        "title": title,
        "cwe": cwe,
        "severity": severity,
        "confidence": "low",
        "classification": UNSUPPORTED,
        "source": "AI-assisted",
        "target": "",
        "evidence": actual,
        "evidence_strength": "weak",
        "risk_score": 0,
        "explanation": reason,
        "reason": reason,
        "remediation": "",
        "limitations": "",
        "ai_rationale": rationale[:MAX_RATIONALE] if isinstance(rationale, str) else "",
    }


def validate_ai_findings(
    claims: list[dict], evidence: dict, local_findings: list[dict] | None = None,
) -> dict:
    """Require evidence anchors and recompute rule context from independent data."""
    if not isinstance(claims, list) or len(claims) > MAX_CLAIMS:
        raise ValueError(f"Expected a list of up to {MAX_CLAIMS} AI claims.")
    index = ai_evidence_index(evidence)
    supported = defaultdict(list)
    function_ids = {
        item["function"]: ref for ref, item in index.items()
        if item["kind"] == "function" and item.get("function")
    }
    for candidate in _candidates(evidence, include_review=True):
        anchors = {item["id"] for item in candidate["evidence"]}
        context = {
            function_ids[item["function"]] for item in candidate["evidence"]
            if item.get("function") in function_ids
        }
        supported[candidate["rule_id"]].append((candidate, anchors, anchors | context))

    accepted = []
    rejected = []
    seen = set()
    local_keys = {(item["rule_id"], item["target"]) for item in local_findings or []}
    duplicate_count = 0
    for claim in claims:
        error = _claim_error(claim)
        if error:
            rejected.append(_rejected(claim, error, index))
            continue
        identifiers = set(claim["evidence_ids"])
        if not identifiers <= index.keys():
            rejected.append(_rejected(claim, "One or more evidence references do not exist in the static results.", index))
            continue
        matches = []
        for candidate, anchors, allowed in supported[claim["rule_id"]]:
            if anchors <= identifiers <= allowed:
                matches.append(candidate)
        if len(matches) != 1:
            rejected.append(
                _rejected(claim, "The references do not jointly support one finding under the independent rule.", index)
            )
            continue
        finding = matches[0]
        identity = (finding["rule_id"], finding["target"])
        if identity in seen:
            duplicate_count += 1
            continue
        seen.add(identity)
        accepted.append(dict(
            finding, source="AI-assisted", also_detected_locally=identity in local_keys,
        ))

    summary = {
        "before_count": len(claims),
        "accepted": accepted,
        "rejected": rejected,
        "duplicate_count": duplicate_count,
    }
    return redact_analysis(summary, sensitive_values=known_sensitive_values(evidence))
