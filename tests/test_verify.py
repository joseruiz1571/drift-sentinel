import json
import subprocess

import pytest

from drift_sentinel import inputs, verify
from drift_sentinel.verify import evaluate


@pytest.mark.parametrize("name,rule", inputs.PAYLOADS.items())
def test_one_byte_change(bundle, name, rule):
    path = bundle / name
    path.write_bytes(path.read_bytes()[:-1] + b"!")
    report = evaluate(bundle)
    assert report["signature"] == "verified"
    assert report["verified_payloads"] == 5
    assert [(f["rule_id"], f["subject"]) for f in report["findings"]] == [(rule, name)]


@pytest.mark.parametrize(
    "name,mutate,rule",
    [
        ("model.json", lambda d: d["model"].update(revision="main"), "AI-01"),
        ("model.json", lambda d: d["model"].update(name="new"), "AI-01"),
        ("mcp.json", lambda d: d["mcp"]["permissions"].append("files.write"), "AI-03"),
        ("mcp.json", lambda d: d["mcp"].update(version="latest"), "AI-03"),
        ("deps.lock.json", lambda d: d["packages"][0].update(version="^2.0.0"), "AI-04"),
        ("deps.lock.json", lambda d: d["packages"][1].update(version="02.0.0"), "AI-04"),
        ("deps.lock.json", lambda d: d["packages"][1].update(sha256="0" * 64), "AI-04"),
    ],
)
def test_manifest_conflicts(bundle, edit, name, mutate, rule):
    edit(name, mutate)
    result = evaluate(bundle)
    assert result["exit_code"] == 1
    assert [f["rule_id"] for f in result["findings"]] == [rule]


def test_rewriting_both_bytes_and_declaration_cannot_repin(bundle, edit):
    (bundle / "weights.bin").write_bytes(b"new bytes")
    edit("model.json", lambda d: d["model"].update(sha256=verify.digest(b"new bytes")))
    (bundle / "aibom.sig").unlink()
    result = evaluate(bundle)
    assert result["exit_code"] == 1
    assert [(f["rule_id"], f["subject"]) for f in result["findings"]] == [
        ("AI-01", "model.json"),
        ("AI-01", "weights.bin"),
        ("AI-06", "aibom.sig"),
    ]


@pytest.mark.parametrize("name", sorted(inputs.FILES))
def test_missing_file_blocks(bundle, name):
    (bundle / name).unlink()
    result = evaluate(bundle)
    assert result["exit_code"] == 2
    assert [(f["rule_id"], f["subject"]) for f in result["findings"]] == [("AI-06", name)]


@pytest.mark.parametrize(
    "name,data",
    [
        ("aibom.json", b"garbage"),
        ("aibom.sig", bytes(64)),
        ("aibom.sig", b"short"),
    ],
)
def test_unauthenticated_record_is_never_consumed(bundle, name, data):
    (bundle / name).write_bytes(data)
    result = evaluate(bundle)
    assert result["signature"] == "invalid"
    assert result["verified_payloads"] == 0
    assert [f["rule_id"] for f in result["findings"]] == ["AI-05"]


@pytest.mark.parametrize(
    "change,rule",
    [
        (lambda d: d.update(release=2), "AI-05"),
        (lambda d: d["subjects"].append(d["subjects"][0]), "AI-05"),
        (lambda d: d["subjects"].append({"file": "../x"}), "AI-05"),
        (lambda d: d["subjects"][0].update(sha256="f" * 64), "AI-05"),
        (lambda d: d["subjects"].pop(), "AI-06"),
    ],
)
def test_subject_comparison_in_isolation(bundle, change, rule):
    # Unit test the post-authentication comparison without a signing key.
    doc = json.loads((bundle / "aibom.json").read_bytes())
    change(doc)
    evaluation = verify.Evaluation()
    evaluation.load_trust()
    evaluation.measured = inputs.pins(evaluation.policy)
    evaluation.check_subjects(json.dumps(doc).encode())
    assert [f["rule_id"] for f in evaluation.findings.values()] == [rule]


@pytest.mark.parametrize("error", [FileNotFoundError(), subprocess.TimeoutExpired("openssl", 5)])
def test_unavailable_verifier(bundle, monkeypatch, error):
    def unavailable(*args, **kwargs):
        raise error

    monkeypatch.setattr(subprocess, "run", unavailable)
    result = evaluate(bundle)
    assert result["signature"] == "unknown"
    assert result["exit_code"] == 2
    assert result["findings"][0]["rule_id"] == "AI-06"


def test_aibom_whitespace_is_part_of_signature(bundle):
    path = bundle / "aibom.json"
    path.write_bytes(path.read_bytes().rstrip())
    report = evaluate(bundle)
    assert report["exit_code"] == 1
    assert report["signature"] == "invalid"
    assert [f["rule_id"] for f in report["findings"]] == ["AI-05"]


@pytest.mark.parametrize(
    "name,mutate,rule,changed,invalid",
    [
        (
            "model.json",
            lambda d: d["model"].update(name="other", sha256="bad"),
            "AI-01",
            "name",
            "sha256",
        ),
        (
            "mcp.json",
            lambda d: d["mcp"].update(permissions=["files.write"], sha256=None),
            "AI-03",
            "permissions",
            "sha256",
        ),
        (
            "deps.lock.json",
            lambda d: d["packages"][0].update(version="latest", name=[]),
            "AI-04",
            "packages[npm].version",
            "packages[npm].name",
        ),
    ],
)
def test_invalid_field_cannot_mask_drift(bundle, edit, name, mutate, rule, changed, invalid):
    edit(name, mutate)
    report = evaluate(bundle)
    assert report["exit_code"] == 1
    assert [(f["rule_id"], f["field"]) for f in report["findings"]] == [
        (rule, changed),
        ("AI-06", invalid),
    ]


def test_invalid_package_cannot_mask_another_pin_in_either_order(bundle, edit):
    def mutate(doc):
        doc["packages"][0].pop("sha256")
        doc["packages"][1]["version"] = "^1.0.0"

    edit("deps.lock.json", mutate)
    first = evaluate(bundle)
    edit("deps.lock.json", lambda d: d["packages"].reverse())
    second = evaluate(bundle)
    assert first["exit_code"] == second["exit_code"] == 1
    assert first["findings"] == second["findings"]
    assert [(f["rule_id"], f["field"]) for f in first["findings"]] == [
        ("AI-04", "packages[pypi].version"),
        ("AI-06", "packages[npm].sha256"),
    ]


def test_unusable_package_identity_does_not_hide_other_package_drift(bundle, edit):
    def mutate(doc):
        doc["packages"][0]["ecosystem"] = []
        doc["packages"][1]["name"] = "changed"

    edit("deps.lock.json", mutate)
    report = evaluate(bundle)
    assert report["exit_code"] == 1
    assert [(f["rule_id"], f["field"]) for f in report["findings"]] == [
        ("AI-04", "packages[pypi].name"),
        ("AI-06", "ecosystem"),
    ]


def test_wrong_numeric_type_and_unknown_field_preserve_revision_change(bundle, edit):
    def mutate(doc):
        doc["unexpected"] = "ignored-content"
        doc["model"].update(sha256=1.5, revision="0" * 40)

    edit("model.json", mutate)
    report = evaluate(bundle)
    assert report["exit_code"] == 1
    assert [(f["rule_id"], f["field"]) for f in report["findings"]] == [
        ("AI-01", "revision"),
        ("AI-06", "schema"),
        ("AI-06", "sha256"),
    ]
