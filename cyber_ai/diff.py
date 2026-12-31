from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _finding_key(item: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(item.get("category", "")),
        str(item.get("id", "")),
        str(item.get("location", "")),
    )


def diff_reports(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two SentinelAudit JSON report dicts to surface regressions and fixes."""
    old_map = {_finding_key(f): f for f in baseline.get("findings", []) if isinstance(f, dict)}
    new_map = {_finding_key(f): f for f in current.get("findings", []) if isinstance(f, dict)}

    old_keys = set(old_map)
    new_keys = set(new_map)
    added = [new_map[k] for k in sorted(new_keys - old_keys)]
    fixed = [old_map[k] for k in sorted(old_keys - new_keys)]
    unchanged_count = len(old_keys & new_keys)

    old_scores = baseline.get("scores") or {}
    new_scores = current.get("scores") or {}
    all_cats = sorted(set(old_scores) | set(new_scores))
    category_deltas = {
        cat: int(new_scores.get(cat, 0)) - int(old_scores.get(cat, 0))
        for cat in all_cats
    }

    old_overall = int(baseline.get("overall_score", 0))
    new_overall = int(current.get("overall_score", 0))

    return {
        "baseline_target": baseline.get("target", ""),
        "current_target": current.get("target", ""),
        "baseline_generated_at": baseline.get("generated_at", ""),
        "current_generated_at": current.get("generated_at", ""),
        "overall_old": old_overall,
        "overall_new": new_overall,
        "overall_delta": new_overall - old_overall,
        "category_deltas": category_deltas,
        "added_count": len(added),
        "fixed_count": len(fixed),
        "unchanged_count": unchanged_count,
        "added": added,
        "fixed": fixed,
    }


def diff_report_files(baseline_path: str | Path, current_path: str | Path) -> dict[str, Any]:
    base_data = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    curr_data = json.loads(Path(current_path).read_text(encoding="utf-8"))
    return diff_reports(base_data, curr_data)
