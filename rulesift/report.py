"""Write the analysis as Markdown, CSV and JSON."""
from __future__ import annotations

import csv
import json
from pathlib import Path

FIELDS = ["severity", "kind", "group", "rule", "name", "related", "line", "detail", "fix", "rule_text"]


def to_markdown(result: dict) -> str:
    sev = result["by_severity"]
    lines = [
        f"# Firewall rule review: {result['source']}",
        "",
        f"**Score {result['score']}/100** · {result['rules']} rules in {result['groups']} rule set(s) · "
        f"{'first match wins' if result['ordered'] else 'unordered (any match allows)'}",
        "",
        "| Critical | High | Medium | Low | Info | Cleanup candidates |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {sev['critical']} | {sev['high']} | {sev['medium']} | {sev['low']} | {sev['info']} | "
        f"{result['cleanup_candidates']} |",
        "",
    ]
    if not result["findings"]:
        lines += ["No findings.", ""]
    else:
        lines += ["## Findings", "", "| Severity | Rule | Finding | Fix |", "|---|---|---|---|"]
        for f in result["findings"]:
            rule = f["rule"] if f["group"] == "default" else f"{f['group']}/{f['rule']}"
            lines.append(f"| {f['severity']} | {_md(rule)} | {_md(f['kind'])}: {_md(f['detail'])} | {_md(f['fix'])} |")
        lines.append("")
    if result["issues"]:
        lines += ["## Rows that could not be read", "", "| Line | Rule | Problem |", "|---|---|---|"]
        for i in result["issues"]:
            lines.append(f"| {i['line'] or ''} | {_md(str(i['rule']))} | {_md(i['problem'])} |")
        lines.append("")
    if result["notes"]:
        lines += ["## Notes", ""] + [f"- {_md(n)}" for n in result["notes"]] + [""]
    return "\n".join(lines)


def _md(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def write_all(result: dict, out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md = out / "firewall_review.md"
    md.write_text(to_markdown(result), encoding="utf-8")
    cs = out / "findings.csv"
    with cs.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(result["findings"])
    js = out / "findings.json"
    js.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return [md, cs, js]
