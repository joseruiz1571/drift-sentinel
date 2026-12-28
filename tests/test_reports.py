import json
import shutil

from drift_sentinel import reports
from drift_sentinel.verify import evaluate


def test_deterministic_reports_across_paths(bundle, tmp_path):
    (bundle / "policy.txt").write_bytes(b"policy change")
    other = shutil.copytree(bundle, tmp_path / "other")
    first, second = tmp_path / "one", tmp_path / "two"
    reports.write(evaluate(bundle), first, bundle)
    reports.write(evaluate(other), second, other)
    for path in first.iterdir():
        assert path.read_bytes() == (second / path.name).read_bytes()
        assert str(tmp_path) not in path.read_text()
    report = json.loads((first / "report.json").read_bytes())
    assert {
        "schema",
        "release",
        "baseline_sha256",
        "key_sha256",
        "inputs",
        "signature",
        "verdict",
        "exit_code",
        "findings",
    } <= report.keys()
    assert len(report["inputs"]) == 11
    (finding,) = report["findings"]
    assert set(finding) == {
        "rule_id",
        "subject",
        "field",
        "expected",
        "observed",
        "reason",
        "remediation",
    }
    (run,) = json.loads((first / "report.sarif").read_bytes())["runs"]
    assert len(run["tool"]["driver"]["rules"]) == 7
    (result,) = run["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "policy.txt"
    for key in ("expected", "observed", "remediation"):
        assert finding[key] in result["message"]["text"]
        assert finding[key] in (first / "summary.md").read_text()


def test_no_untrusted_markup_or_file_contents(bundle, tmp_path, edit):
    attack = "<script>secret-marker</script>\n::warning::foo"
    edit("mcp.json", lambda d: d["mcp"].update(name=attack))
    (bundle / "prompt.txt").write_text(attack)
    (bundle / "secret-marker").touch()
    out = tmp_path / "reports"
    report = evaluate(bundle)
    assert [f["rule_id"] for f in report["findings"]] == ["AI-02", "AI-06", "AI-07"]
    reports.write(report, out, bundle)
    for file in out.iterdir():
        assert "secret-marker" not in file.read_text()
        assert "::warning" not in file.read_text()


def test_output_does_not_follow_existing_file_symlinks(bundle, tmp_path):
    out = tmp_path / "reports"
    out.mkdir()
    victim = bundle / "prompt.txt"
    original = victim.read_bytes()
    (out / "report.json").symlink_to(victim)
    (out / "keep").write_text("existing")
    reports.write(evaluate(bundle), out, bundle)
    assert victim.read_bytes() == original
    assert (out / "keep").read_text() == "existing"
