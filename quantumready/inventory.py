"""Build the machine-readable cryptographic inventory and readiness score."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

from quantumready import __version__
from quantumready import remediation as remediation_db
from quantumready.rules import QUANTUM_STATUSES, RISK_LEVELS, RISK_ORDER
from quantumready.scanner import Finding, ScanResult

SCHEMA_URL = "https://github.com/seyhunak/quantumready/blob/main/schema/inventory-v1.schema.json"

RISK_WEIGHTS = {"info": 0.0, "low": 1.0, "medium": 3.0, "high": 8.0, "critical": 20.0}
SCORE_SCALE = 60.0


def compute_score(findings: List[Finding]) -> int:
    """0-100 readiness score; 100 means nothing quantum-vulnerable or weak was found.

    Each rule contributes its risk weight once, plus a diminishing amount for repeat
    occurrences, so a single pattern repeated 500 times does not dominate the score.
    """
    per_rule: Dict[str, List[Finding]] = defaultdict(list)
    for finding in findings:
        per_rule[finding.rule_id].append(finding)
    penalty = 0.0
    for items in per_rule.values():
        worst = max(items, key=lambda f: RISK_ORDER[f.risk])
        weight = RISK_WEIGHTS[worst.risk]
        penalty += weight * (1.0 + 0.25 * min(len(items) - 1, 8))
    return int(round(100.0 * math.exp(-penalty / SCORE_SCALE)))


def grade_for(score: int) -> str:
    for threshold, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= threshold:
            return grade
    return "F"


def label_for(score: int, has_pqc: bool) -> str:
    if score >= 90:
        return "Quantum-ready" if has_pqc else "Low exposure"
    if score >= 60:
        return "Transition in progress" if has_pqc else "Moderate exposure"
    return "Migrating, high exposure remains" if has_pqc else "High exposure"


def build_inventory(result: ScanResult, target: Optional[dict] = None) -> dict:
    findings = result.findings
    by_risk = Counter(f.risk for f in findings)
    by_status = Counter(f.quantum_status for f in findings)
    by_category = Counter(f.category for f in findings)
    has_pqc = any(f.quantum_status in ("resistant", "hybrid") for f in findings)
    score = compute_score(findings)

    assets: Dict[tuple, dict] = {}
    for f in findings:
        key = (f.algorithm, f.category, f.quantum_status)
        asset = assets.setdefault(key, {
            "algorithm": f.algorithm, "category": f.category, "quantum_status": f.quantum_status,
            "highest_risk": f.risk, "occurrences": 0, "files": [],
        })
        asset["occurrences"] += 1
        if RISK_ORDER[f.risk] > RISK_ORDER[asset["highest_risk"]]:
            asset["highest_risk"] = f.risk
        if f.file not in asset["files"]:
            asset["files"].append(f.file)
    asset_list = sorted(assets.values(), key=lambda a: (-RISK_ORDER[a["highest_risk"]], -a["occurrences"],
                                                        a["algorithm"]))

    actions: Dict[str, dict] = {}
    for f in findings:
        action = actions.setdefault(f.remediation, {"id": f.remediation, "highest_risk": f.risk, "findings": 0})
        action["findings"] += 1
        if RISK_ORDER[f.risk] > RISK_ORDER[action["highest_risk"]]:
            action["highest_risk"] = f.risk
    ordered_actions = sorted(actions.values(), key=lambda a: (-RISK_ORDER[a["highest_risk"]], -a["findings"]))
    remediations = []
    for action in ordered_actions:
        if action["highest_risk"] == "info" and action["id"] not in ("pqc", "pqc-hybrid"):
            continue  # every occurrence is already part of a hybrid deployment
        info = remediation_db.get(action["id"])
        remediations.append({**action, **info})

    return {
        "$schema": SCHEMA_URL,
        "tool": {"name": "quantumready", "version": __version__,
                 "url": "https://github.com/seyhunak/quantumready"},
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "target": target or {"type": "local", "source": result.root},
        "summary": {
            "score": score,
            "grade": grade_for(score),
            "label": label_for(score, has_pqc),
            "post_quantum_detected": has_pqc,
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "languages": dict(sorted(result.languages.items())),
            "findings": len(findings),
            "by_risk": {level: by_risk.get(level, 0) for level in reversed(RISK_LEVELS)},
            "by_quantum_status": {status: by_status.get(status, 0) for status in QUANTUM_STATUSES},
            "by_category": dict(sorted(by_category.items())),
            "duration_ms": result.duration_ms,
        },
        "assets": asset_list,
        "remediations": remediations,
        "findings": [f.to_dict() for f in findings],
        "errors": result.errors,
    }
