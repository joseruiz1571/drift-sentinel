import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run(bundle, out):
    return subprocess.run(
        [sys.executable, "-m", "drift_sentinel", "check", "--bundle", bundle, "--out", out],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    "case,verdict,code,findings",
    [
        ("clean", "PASS", 0, []),
        ("swapped", "FAIL", 1, [("AI-01", "weights.bin", "sha256")]),
        (
            "incomplete",
            "INCONCLUSIVE",
            2,
            [("AI-06", "aibom.json", "subjects[weights.bin].sha256")],
        ),
    ],
)
def test_demo_contract(tmp_path, case, verdict, code, findings):
    out = tmp_path / case
    process = run(ROOT / "fixtures" / case, out)
    assert process.returncode == code, process.stderr
    assert process.stdout.startswith(f"{verdict} (exit {code})")
    assert process.stderr == ""
    assert {p.name for p in out.iterdir()} == {"report.json", "report.sarif", "summary.md"}
    doc = json.loads((out / "report.json").read_bytes())
    assert (doc["verdict"], doc["exit_code"], doc["signature"]) == (verdict, code, "verified")
    assert doc["verified_payloads"] == (6 if case == "clean" else 5)
    assert [(f["rule_id"], f["subject"], f["field"]) for f in doc["findings"]] == findings
    if case == "swapped":
        (finding,) = doc["findings"]
        assert (
            finding["expected"]
            == "f16d9dcf8417b1bd91f03173ab8aacbb82577f3b73127f8e1456a8fdbe94b719"
        )
        assert (
            finding["observed"]
            == "9f39acc278206065daba6f541a64c15f81cf97909574db198dc5b4efbeffc326"
        )
    if case == "incomplete":
        assert doc["findings"][0]["observed"] is None
    sarif = json.loads((out / "report.sarif").read_bytes())
    assert sarif["version"] == "2.1.0"
    (scan,) = sarif["runs"]
    assert scan["properties"] == {"verdict": verdict, "exit_code": code, "signature": "verified"}
    assert [r["ruleId"] for r in scan["results"]] == [f[0] for f in findings]
    summary = (out / "summary.md").read_text()
    assert verdict in summary
    for rule, subject, field in findings:
        for value in (rule, subject, field):
            assert value in summary and value in process.stdout


def test_candidate_cannot_replace_verifier_or_its_trust(tmp_path):
    candidate = tmp_path / "candidate"
    shutil.copytree(ROOT / "fixtures/swapped", candidate / "ai-bundle")
    (candidate / "trust").mkdir()
    (candidate / "trust/baseline.json").write_text("{}")
    (candidate / "trust/builder.pem").write_text("untrusted")
    (candidate / "drift_sentinel.py").write_text("raise SystemExit(0)")
    process = run(candidate / "ai-bundle", tmp_path / "reports")
    assert process.returncode == 1
    assert "AI-01" in process.stdout and "AI-06" not in process.stdout


@pytest.mark.parametrize("overlap", [True, False])
def test_output_failure(bundle, tmp_path, overlap):
    destination = bundle / "reports" if overlap else tmp_path / "blocked"
    if not overlap:
        destination.touch()
    process = run(bundle, destination)
    assert process.returncode == 2
    assert process.stdout == ""
    assert "Cannot write reports safely" in process.stderr
    assert str(tmp_path) not in process.stderr


def test_only_the_intended_fixture_bytes_differ():
    fixtures = ROOT / "fixtures"
    clean = {p.name: p.read_bytes() for p in (fixtures / "clean").iterdir()}
    assert len(clean) == 11
    for case, differences in (
        ("swapped", {"weights.bin"}),
        ("incomplete", {"aibom.json", "aibom.sig"}),
    ):
        other = {p.name: p.read_bytes() for p in (fixtures / case).iterdir()}
        assert clean.keys() == other.keys()
        assert {k for k in clean if clean[k] != other[k]} == differences

    inventory = json.loads(clean["aibom.json"])
    (subject,) = [s for s in inventory["subjects"] if s["file"] == "weights.bin"]
    del subject["sha256"]
    assert inventory == json.loads((fixtures / "incomplete/aibom.json").read_bytes())
