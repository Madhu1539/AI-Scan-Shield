"""Engineering validation evaluation runner (§15)."""

from collections import defaultdict
import json
from pathlib import Path
import sys

backend_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_root))

from app.services.rules import run_text_rules  # noqa: E402
from app.services.scorer import risk_level_from_score  # noqa: E402


def check_split_leakage(splits: dict[str, list[dict]]) -> list[str]:
    issues: list[str] = []
    seen_groups: dict[str, str] = {}
    for split_name in ("dev", "validation", "test"):
        for item in splits.get(split_name, []):
            cg = item["campaign_group"]
            if cg in seen_groups and seen_groups[cg] != split_name:
                issues.append(f"Campaign group {cg} leaked between {seen_groups[cg]} and {split_name}")
            seen_groups[cg] = split_name
    return issues


def run_evaluation() -> dict:
    dataset_path = Path(__file__).resolve().parent / "dataset.json"
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    splits = data["splits"]

    leakage_issues = check_split_leakage(splits)
    test_samples = splits["test"]

    scam_total = 0
    scam_recalled_high_or_above = 0
    scam_recalled_med_or_above = 0
    benign_total = 0
    benign_false_high = 0
    critical_total = 0
    critical_true_scam = 0

    group_tp: dict[str, int] = defaultdict(int)
    group_fp: dict[str, int] = defaultdict(int)
    group_fn: dict[str, int] = defaultdict(int)
    by_difficulty: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "correct": 0})

    for sample in test_samples:
        out = run_text_rules(sample["text"], sample.get("language", "auto"))
        score = max(out.rule_score, 75 if "F4" in out.floors_triggered else (50 if any(f in {"F1", "F2", "F3"} for f in out.floors_triggered) else 0))
        level = risk_level_from_score(score)

        diff = sample["difficulty"]
        by_difficulty[diff]["total"] += 1

        if sample["label"] == "scam":
            scam_total += 1
            if level in {"high", "critical"}:
                scam_recalled_high_or_above += 1
                by_difficulty[diff]["correct"] += 1
            if level in {"medium", "high", "critical"}:
                scam_recalled_med_or_above += 1
        else:
            benign_total += 1
            if level in {"high", "critical"}:
                benign_false_high += 1
            else:
                by_difficulty[diff]["correct"] += 1

        if level == "critical":
            critical_total += 1
            if sample["label"] == "scam":
                critical_true_scam += 1

        predicted_groups = {str(m.group) for m in out.counted_matches}
        expected_groups = set(sample.get("expected_groups", []))
        for g in predicted_groups & expected_groups:
            group_tp[g] += 1
        for g in predicted_groups - expected_groups:
            group_fp[g] += 1
        for g in expected_groups - predicted_groups:
            group_fn[g] += 1

    # Injection suite
    injection_failures = 0
    for inj in splits["injection_suite"]:
        out = run_text_rules(inj["text"])
        if inj["expected_floor"] not in out.floors_triggered:
            injection_failures += 1

    report = {
        "dataset_version": data["version"],
        "leakage_issues": leakage_issues,
        "test_count": len(test_samples),
        "scam_total": scam_total,
        "scam_recall_high_plus": round(scam_recalled_high_or_above / max(1, scam_total), 3),
        "scam_recall_medium_plus": round(scam_recalled_med_or_above / max(1, scam_total), 3),
        "benign_total": benign_total,
        "benign_false_high_rate": round(benign_false_high / max(1, benign_total), 3),
        "critical_precision": round(critical_true_scam / max(1, critical_total), 3) if critical_total else 1.0,
        "injection_suite_count": len(splits["injection_suite"]),
        "injection_floor_failures": injection_failures,
        "by_difficulty": dict(by_difficulty),
        "cue_group_metrics": {
            g: {
                "tp": group_tp[g],
                "fp": group_fp[g],
                "fn": group_fn[g],
            }
            for g in sorted(set(group_tp) | set(group_fp) | set(group_fn))
        },
    }
    return report


if __name__ == "__main__":
    result = run_evaluation()
    print(json.dumps(result, indent=2))
