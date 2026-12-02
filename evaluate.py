"""Measure the three experiments against the self-authored fixture manifest."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from workflow import DemoError, analyze, availability

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"
OUTPUT = ROOT / "docs/evaluation.json"


def summarize(samples: list[dict], predictions: dict[str, set[str]]) -> dict:
    """Count each sample/rule combination once across the complete labeled cohort."""
    tp = fp = fn = 0
    for sample in samples:
        predicted = predictions[sample["id"]]
        expected = set(sample["expected_rules"])
        tp += len(predicted & expected)
        fp += len(predicted - expected)
        fn += len(expected - predicted)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def _rule_ids(rows: list[dict]) -> set[str]:
    return {row["rule_id"] for row in rows if isinstance(row, dict) and isinstance(row.get("rule_id"), str)}


def _record(name: str, status: str, detail: str) -> dict:
    return {"experiment": name, "status": status, "detail": detail,
            "tp": None, "fp": None, "fn": None, "precision": None, "recall": None,
            "f1": None, "elapsed_seconds": None}


def _evaluate(samples: list[dict], *, mode: str, consent: bool) -> tuple[dict, str | None]:
    results = {}
    for sample in samples:
        print(f"{mode}: {sample['id']}", flush=True)
        try:
            result = analyze(SAMPLES / sample["file"], mode=mode, consent=consent)
        except DemoError as exc:
            return results, f"{sample['id']}: {exc}"
        if not result["complete"]:
            return results, f"{sample['id']}: full evidence extraction did not complete."
        results[sample["id"]] = {
            "findings": _rule_ids(result["findings"]),
            "ai_findings": _rule_ids(result["ai_findings"]),
            "elapsed_seconds": result["elapsed_seconds"],
            "before_validation_seconds": result["before_validation_seconds"],
        }
    return results, None


def _write(result: dict) -> None:
    OUTPUT.parent.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=OUTPUT.parent, delete=False) as staged:
        temporary = Path(staged.name)
        json.dump(result, staged, indent=2, allow_nan=False)
        staged.write("\n")
    try:
        temporary.replace(OUTPUT)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloud-consent", action="store_true", help="Send eligible synthetic evidence to ChatGPT for B and C.")
    args = parser.parse_args()
    manifest = json.loads((SAMPLES / "expected_findings.json").read_text(encoding="utf-8"))
    samples = [sample for sample in manifest["samples"] if (SAMPLES / sample["file"]).is_file()]
    ids = {sample["id"] for sample in samples}
    excluded = [sample["id"] for sample in manifest["samples"] if sample["id"] not in ids]
    statuses = availability()
    records = []
    local_name = "A · Local static analysis"
    ai_name = "B · AI claims before validation"
    hybrid_name = "C · Hybrid validated analysis"
    if not samples or not statuses["local"]["available"]:
        reason = "No eligible compiled fixtures were found." if not samples else statuses["local"]["detail"]
        records.append(_record(local_name, "Blocked", reason))
    else:
        local, failure = _evaluate(samples, mode="local", consent=False)
        if failure:
            records.append(_record(local_name, "Blocked", failure))
        else:
            predictions = {sample_id: result["findings"] for sample_id, result in local.items()}
            records.append({
                **_record(local_name, "Measured", "Independent static rule output."),
                **summarize(samples, predictions),
                "elapsed_seconds": round(sum(result["elapsed_seconds"] for result in local.values()), 3),
                "predictions": {sample_id: sorted(values) for sample_id, values in predictions.items()},
            })

    if not samples or not statuses["ai"]["available"] or not args.cloud_consent:
        if not samples:
            reason = "No eligible compiled fixtures were found."
        elif not statuses["ai"]["available"]:
            reason = statuses["ai"]["detail"]
        else:
            reason = "Run with --cloud-consent to authorize transmission of the synthetic fixture evidence."
        records.extend((_record(ai_name, "Blocked", reason), _record(hybrid_name, "Blocked", reason)))
    else:
        assisted, failure = _evaluate(samples, mode="ai", consent=True)
        if failure:
            records.extend((_record(ai_name, "Blocked", failure), _record(hybrid_name, "Blocked", failure)))
        else:
            descriptions = (
                (ai_name, "ai_findings", "before_validation_seconds",
                 "Raw model labels from the same AI runs as C. Time includes shared extraction before validation."),
                (hybrid_name, "findings", "elapsed_seconds",
                 "Local and independently validated AI labels. Time includes the complete workflow."),
            )
            for name, field, timing, detail in descriptions:
                predictions = {sample_id: result[field] for sample_id, result in assisted.items()}
                records.append({
                    **_record(name, "Measured", detail),
                    **summarize(samples, predictions),
                    "elapsed_seconds": round(sum(result[timing] for result in assisted.values()), 3),
                    "predictions": {sample_id: sorted(values) for sample_id, values in predictions.items()},
                })
    _write({
        "unit": "One rule identifier per compiled sample. Multiple findings for the same rule count once.",
        "ground_truth": "Source-backed labels and compiler mitigation settings in samples/expected_findings.json.",
        "cohort": sorted(ids),
        "excluded_unbuilt": excluded,
        "experiments": records,
    })
    for record in records:
        print(f"{record['experiment']}: {record['status']} · {record['detail']}")
    return 0 if all(record["status"] == "Measured" for record in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
