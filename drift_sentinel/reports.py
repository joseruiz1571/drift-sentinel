"""Render each format from the same sanitized decision."""

import json
import tempfile
from pathlib import Path

from .inputs import FILES, PAYLOADS, TRUST
from .verify import RULES


def encode(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def display(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, separators=(",", ":"))


def message(finding):
    expected = display(finding["expected"])
    observed = display(finding["observed"])
    return (
        f"{finding['subject']} {finding['field']} — {finding['reason']}. "
        f"Expected {expected}, observed {observed}. {finding['remediation']}"
    )


def sarif(report):
    results = []
    for f in report["findings"]:
        result = {
            "ruleId": f["rule_id"],
            "level": "error",
            "message": {"text": message(f)},
        }
        if f["subject"] in FILES:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": f["subject"]}}}
            ]
        results.append(result)
    rules = [
        {"id": rule, "shortDescription": {"text": title}, "help": {"text": help_text}}
        for rule, (title, help_text) in RULES.items()
    ]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "Drift Sentinel", "rules": rules}},
                "properties": {k: report[k] for k in ("verdict", "exit_code", "signature")},
                "results": results,
            }
        ],
    }


def headline(report):
    return (
        f"{report['verdict']} (exit {report['exit_code']}) — "
        f"signature {report['signature']}, "
        f"{report['verified_payloads']}/{len(PAYLOADS)} payloads verified"
    )


def markdown(report):
    lines = [
        f"# Drift Sentinel — {headline(report)}",
        "",
        f"Release {display(report['release'])} · Baseline SHA-256 "
        f"`{display(report['baseline_sha256'])}`",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. All required checks passed.")
    else:
        lines.extend(
            [
                "| Rule | Subject | Field | Expected | Observed | Reason | Owner action |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for f in report["findings"]:
            cells = [
                display(f[k]).replace("|", "&#124;").replace("`", "&#96;")
                for k in (
                    "rule_id",
                    "subject",
                    "field",
                    "expected",
                    "observed",
                    "reason",
                    "remediation",
                )
            ]
            lines.append("| " + " | ".join(f"`{cell}`" for cell in cells) + " |")
    return "\n".join(lines) + "\n"


def write(report, out, bundle):
    # Stage all three files before replacing any. Never follow existing report links.
    destination = out.resolve()
    if any(destination.is_relative_to(root.resolve()) for root in (bundle, TRUST)):
        raise ValueError("Overlapping paths")
    outputs = {
        "report.json": encode(report),
        "report.sarif": encode(sarif(report)),
        "summary.md": markdown(report),
    }
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        for name, text in outputs.items():
            (Path(temp) / name).write_text(text, encoding="utf-8", newline="\n")
        for name in outputs:
            (Path(temp) / name).replace(out / name)
