"""Check model claims against independently extracted, rule-relevant evidence."""

import json
import re

MAX_CLAIMS = 40
MAX_RATIONALE = 400
MAX_ID_LENGTH = 180
_ID = re.compile(r"^apk:[a-z0-9._:-]+$")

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
                    "rule_id": {"type": "string", "enum": []},
                    "evidence_ids": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 1,
                        "items": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LENGTH},
                    },
                    "rationale": {"type": "string", "minLength": 1, "maxLength": MAX_RATIONALE},
                },
            },
        }
    },
}


def parse_ai_output(payload: str, *, rules) -> list[dict]:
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
    for claim in claims:
        if error := _claim_error(claim, rules):
            raise ValueError(error)
    return claims


def _claim_error(claim: object, rules) -> str | None:
    if not isinstance(claim, dict) or set(claim) != {"rule_id", "evidence_ids", "rationale"}:
        return "The claim does not match the rule, evidence, and rationale schema."
    if not isinstance(claim["rule_id"], str) or claim["rule_id"] not in rules:
        return "The claim refers to an unknown rule."
    identifiers = claim["evidence_ids"]
    if not isinstance(identifiers, list) or len(identifiers) != 1:
        return "The claim does not contain an allowed number of evidence references."
    if any(
        not isinstance(ref, str) or len(ref) > MAX_ID_LENGTH or not _ID.fullmatch(ref)
        for ref in identifiers
    ):
        return "The claim contains an invalid evidence reference."
    rationale = claim["rationale"]
    if not isinstance(rationale, str) or len(rationale) > MAX_RATIONALE or not rationale.strip():
        return "The claim does not contain a valid rationale."
    return None
