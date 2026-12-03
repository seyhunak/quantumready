"""Render the inventory as console text, Markdown or self-contained HTML."""

from __future__ import annotations

import html
from typing import Dict, List

from quantumready.rules import QUANTUM_STATUSES, RISK_LEVELS

MAX_FINDINGS_PER_LEVEL = 200

STATUS_LABELS = {
    "vulnerable": "Quantum-vulnerable",
    "weakened": "Weakened (Grover)",
    "classically-broken": "Insecure today",
    "hybrid": "Hybrid PQC",
    "resistant": "Quantum-resistant",
    "unknown": "Review",
}


def _target_name(inv: dict) -> str:
    target = inv["target"]
    name = target.get("source", "")
    if target.get("ref"):
        name += f"@{target['ref']}"
    return name


def _location(finding: dict) -> str:
    return f"{finding['file']}:{finding['line']}"


# ---------------------------------------------------------------- console
def render_console(inv: dict, max_findings: int = 15) -> str:
    s = inv["summary"]
    lines = [
        f"QuantumReady {inv['tool']['version']} — {_target_name(inv)}",
        "",
        f"  Readiness score : {s['score']}/100 (grade {s['grade']}) — {s['label']}",
        f"  Files scanned   : {s['files_scanned']}",
        f"  Findings        : {s['findings']}  "
        + "  ".join(f"{level}={count}" for level, count in s["by_risk"].items() if count),
        f"  Post-quantum    : {'detected' if s['post_quantum_detected'] else 'not detected'}",
        "",
    ]
    if inv["assets"]:
        lines.append("  Cryptographic inventory")
        for asset in inv["assets"][:20]:
            lines.append(
                f"    {asset['highest_risk'].upper():<8} {asset['algorithm'][:34]:<34} "
                f"{STATUS_LABELS.get(asset['quantum_status'], asset['quantum_status']):<20} x{asset['occurrences']}"
            )
        lines.append("")
    actionable = [f for f in inv["findings"] if f["risk"] != "info"]
    if actionable:
        lines.append("  Top findings")
        for f in actionable[:max_findings]:
            lines.append(f"    [{f['risk'].upper()}] {f['title']} — {_location(f)}")
        if len(actionable) > max_findings:
            lines.append(f"    … and {len(actionable) - max_findings} more (see the JSON / HTML report)")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------- markdown
def _md(text: object) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def render_markdown(inv: dict) -> str:
    s = inv["summary"]
    out: List[str] = [
        f"# Quantum Readiness Report: `{_md(_target_name(inv))}`",
        "",
        f"Generated {inv['generated_at']} by [QuantumReady]({inv['tool']['url']}) v{inv['tool']['version']}.",
        "",
        f"## Score: **{s['score']}/100** (grade {s['grade']}) — {s['label']}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Files scanned | {s['files_scanned']} |",
        f"| Findings | {s['findings']} |",
    ]
    for level, count in s["by_risk"].items():
        out.append(f"| {level.capitalize()} | {count} |")
    out.append(f"| Post-quantum cryptography detected | {'yes' if s['post_quantum_detected'] else 'no'} |")
    out += ["", "## Cryptographic inventory", ""]
    if inv["assets"]:
        out += ["| Algorithm | Category | Quantum status | Highest risk | Occurrences | Files |",
                "| --- | --- | --- | --- | ---: | --- |"]
        for a in inv["assets"]:
            files = ", ".join(f"`{_md(f)}`" for f in a["files"][:5])
            if len(a["files"]) > 5:
                files += f" +{len(a['files']) - 5} more"
            out.append(f"| {_md(a['algorithm'])} | {a['category']} | "
                       f"{STATUS_LABELS.get(a['quantum_status'], a['quantum_status'])} | {a['highest_risk']} | "
                       f"{a['occurrences']} | {files} |")
    else:
        out.append("No cryptographic usage detected.")

    out += ["", "## Priority actions", ""]
    for i, r in enumerate(inv["remediations"], 1):
        out.append(f"### {i}. {r['title']}")
        out.append("")
        out.append(f"*{r['findings']} finding(s), highest risk: **{r['highest_risk']}***")
        out.append("")
        if r.get("summary"):
            out += [r["summary"], ""]
        for step in r.get("steps", []):
            out.append(f"- {step}")
        if r.get("references"):
            out.append("")
            out.append("References: " + ", ".join(f"<{ref}>" for ref in r["references"]))
        out.append("")

    out += ["## Findings", ""]
    by_level: Dict[str, List[dict]] = {}
    for f in inv["findings"]:
        by_level.setdefault(f["risk"], []).append(f)
    for level in reversed(RISK_LEVELS):
        items = by_level.get(level, [])
        if not items:
            continue
        out += [f"### {level.capitalize()} ({len(items)})", "",
                "| Rule | Finding | Location | Code |", "| --- | --- | --- | --- |"]
        for f in items[:MAX_FINDINGS_PER_LEVEL]:
            title = _md(f["title"]) + (f"<br>_{_md(f['note'])}_" if f.get("note") else "")
            out.append(f"| {f['rule_id']} | {title} | `{_md(_location(f))}` | `{_md(f['snippet'])}` |")
        if len(items) > MAX_FINDINGS_PER_LEVEL:
            out.append(f"\n… {len(items) - MAX_FINDINGS_PER_LEVEL} more in the JSON inventory.")
        out.append("")

    out += ["## Legend", ""]
    for status, description in QUANTUM_STATUSES.items():
        out.append(f"- **{STATUS_LABELS[status]}** (`{status}`): {description}")
    out += ["", "_QuantumReady is a static, pattern-based scanner. Findings are leads for review, "
                "not a complete security audit._", ""]
    return "\n".join(out)


# ------------------------------------------------------------------- html
_CSS = """
:root{--bg:#0b0d12;--panel:#141821;--line:#232a36;--text:#e6e9ef;--muted:#9aa4b2;--accent:#8b5cf6;
--critical:#ef4444;--high:#f97316;--medium:#eab308;--low:#3b82f6;--info:#64748b;--good:#22c55e}
@media (prefers-color-scheme: light){:root{--bg:#f7f8fa;--panel:#fff;--line:#e3e6eb;--text:#151922;--muted:#5b6472}}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--text)}main{max-width:1120px;margin:0 auto;padding:40px 24px 80px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:40px 0 12px}h3{font-size:16px;margin:0 0 6px}
.muted{color:var(--muted)}code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace}
.hero{display:grid;grid-template-columns:200px 1fr;gap:24px;align-items:center;background:var(--panel);
border:1px solid var(--line);border-radius:14px;padding:24px;margin-top:24px}
.score{font-size:56px;font-weight:700;line-height:1}.score small{font-size:18px;color:var(--muted)}
.bar{height:8px;border-radius:4px;background:var(--line);overflow:hidden;margin-top:12px}
.bar span{display:block;height:100%}
.stats{display:flex;flex-wrap:wrap;gap:10px}.stat{background:var(--bg);border:1px solid var(--line);
border-radius:10px;padding:10px 14px;min-width:110px}.stat b{display:block;font-size:20px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
border-radius:12px;overflow:hidden}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);
vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
tr:last-child td{border-bottom:0}td code{word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.critical{background:var(--critical)}.high{background:var(--high)}.medium{background:var(--medium);color:#111}
.low{background:var(--low)}.info{background:var(--info)}
.action{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:10px 0}
.action ul{margin:8px 0 0;padding-left:20px}.note{font-size:13px;color:var(--muted);margin-top:4px}
footer{margin-top:48px;font-size:13px;color:var(--muted)}a{color:var(--accent)}
"""


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def _score_color(score: int) -> str:
    if score >= 90:
        return "var(--good)"
    if score >= 60:
        return "var(--medium)"
    return "var(--critical)"


def render_html(inv: dict) -> str:
    s = inv["summary"]
    parts: List[str] = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        f"<title>Quantum Readiness Report — {_e(_target_name(inv))}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>Quantum Readiness Report</h1><div class=\"muted\"><code>{_e(_target_name(inv))}</code> · "
        f"generated {_e(inv['generated_at'])} by QuantumReady v{_e(inv['tool']['version'])}</div>",
        "<section class=\"hero\"><div>",
        f"<div class=\"score\">{s['score']}<small>/100</small></div>",
        f"<div class=\"bar\"><span style=\"width:{s['score']}%;background:{_score_color(s['score'])}\"></span></div>",
        f"<div style=\"margin-top:8px\"><b>Grade {_e(s['grade'])}</b> · {_e(s['label'])}</div></div>",
        "<div class=\"stats\">",
        f"<div class=\"stat\"><b>{s['files_scanned']}</b><span class=\"muted\">files scanned</span></div>",
        f"<div class=\"stat\"><b>{s['findings']}</b><span class=\"muted\">findings</span></div>",
    ]
    for level, count in s["by_risk"].items():
        parts.append(f"<div class=\"stat\"><b>{count}</b><span class=\"badge {level}\">{level}</span></div>")
    parts.append(f"<div class=\"stat\"><b>{'Yes' if s['post_quantum_detected'] else 'No'}</b>"
                 "<span class=\"muted\">PQC detected</span></div></div></section>")

    parts.append("<h2>Cryptographic inventory</h2>")
    if inv["assets"]:
        parts.append("<table><thead><tr><th>Algorithm</th><th>Category</th><th>Quantum status</th>"
                     "<th>Risk</th><th>Occurrences</th><th>Files</th></tr></thead><tbody>")
        for a in inv["assets"]:
            files = "<br>".join(f"<code>{_e(f)}</code>" for f in a["files"][:5])
            if len(a["files"]) > 5:
                files += f"<br><span class=\"muted\">+{len(a['files']) - 5} more</span>"
            parts.append(
                f"<tr><td><b>{_e(a['algorithm'])}</b></td><td>{_e(a['category'])}</td>"
                f"<td>{_e(STATUS_LABELS.get(a['quantum_status'], a['quantum_status']))}</td>"
                f"<td><span class=\"badge {_e(a['highest_risk'])}\">{_e(a['highest_risk'])}</span></td>"
                f"<td>{a['occurrences']}</td><td>{files}</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p class=\"muted\">No cryptographic usage detected.</p>")

    parts.append("<h2>Priority actions</h2>")
    for i, r in enumerate(inv["remediations"], 1):
        steps = "".join(f"<li>{_e(step)}</li>" for step in r.get("steps", []))
        refs = ""
        if r.get("references"):
            refs = "<div class=\"note\">References: " + ", ".join(
                f"<a href=\"{_e(ref)}\">{_e(ref)}</a>" for ref in r["references"]) + "</div>"
        parts.append(
            f"<div class=\"action\"><h3>{i}. {_e(r['title'])} "
            f"<span class=\"badge {_e(r['highest_risk'])}\">{_e(r['highest_risk'])}</span></h3>"
            f"<div class=\"muted\">{r['findings']} finding(s). {_e(r.get('summary', ''))}</div>"
            f"<ul>{steps}</ul>{refs}</div>")

    parts.append("<h2>Findings</h2>")
    findings = inv["findings"]
    if findings:
        parts.append("<table><thead><tr><th>Risk</th><th>Finding</th><th>Location</th><th>Code</th>"
                     "</tr></thead><tbody>")
        for f in findings[: MAX_FINDINGS_PER_LEVEL * 3]:
            note = f"<div class=\"note\">{_e(f['note'])}</div>" if f.get("note") else ""
            parts.append(
                f"<tr><td><span class=\"badge {_e(f['risk'])}\">{_e(f['risk'])}</span></td>"
                f"<td>{_e(f['title'])}<div class=\"note\">{_e(f['rule_id'])} · "
                f"{_e(STATUS_LABELS.get(f['quantum_status'], f['quantum_status']))}</div>{note}</td>"
                f"<td><code>{_e(_location(f))}</code></td><td><code>{_e(f['snippet'])}</code></td></tr>")
        parts.append("</tbody></table>")
        if len(findings) > MAX_FINDINGS_PER_LEVEL * 3:
            parts.append(f"<p class=\"muted\">{len(findings) - MAX_FINDINGS_PER_LEVEL * 3} more findings are in "
                         "the JSON inventory.</p>")
    else:
        parts.append("<p class=\"muted\">No findings.</p>")

    parts.append(
        "<footer>QuantumReady is a static, pattern-based scanner: findings are leads for review, not a complete "
        f"security audit. <a href=\"{_e(inv['tool']['url'])}\">github.com/seyhunak/quantumready</a></footer>"
        "</main></body></html>")
    return "\n".join(parts)
