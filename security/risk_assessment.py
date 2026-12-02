"""Explainable prioritization for a defensive static-analysis review."""

SEVERITY = {"info": 0.10, "low": 0.30, "medium": 0.65, "high": 1.0}
CONFIDENCE = {"low": 0.25, "medium": 0.60, "high": 1.0}
EVIDENCE = {"weak": 0.25, "moderate": 0.60, "strong": 1.0}
IMPACT = {"low": 0.30, "medium": 0.65, "high": 1.0}


def risk_score(severity: str, confidence: str, evidence_strength: str, impact: str) -> int:
    """Compute 35% severity, 25% confidence, 25% evidence, and 15% impact."""
    return round(
        35 * SEVERITY[severity]
        + 25 * CONFIDENCE[confidence]
        + 25 * EVIDENCE[evidence_strength]
        + 15 * IMPACT[impact]
    )
