import json
import os

import pytest

from drift_sentinel import inputs
from drift_sentinel.verify import evaluate


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schema":1,"schema":1}',
        b'{"schema":true}',
        b'{"schema":1.0}',
        b'{"schema":2}',
        b'{"schema":1,"extra":0}',
        b'{"schema":NaN}',
        b'{"schema":Infinity}',
        b'{"schema":1e500}',
        b"\xff",
        b"[" * 2000 + b"]" * 2000,
        b"null",
        b'{"schema":1} trailing',
    ],
)
def test_closed_json(raw):
    with pytest.raises(inputs.Invalid):
        inputs.document(raw, set())


@pytest.mark.parametrize(
    "name,mutate",
    [
        ("model.json", lambda d: d["model"].update(extra="no")),
        ("model.json", lambda d: d["model"].update(name="../../other")),
        ("model.json", lambda d: d["model"].update(sha256="F" * 64)),
        ("model.json", lambda d: d["model"].update(revision=True)),
        ("mcp.json", lambda d: d["mcp"].update(permissions=["a", "a"])),
        ("mcp.json", lambda d: d["mcp"].update(permissions=[{}])),
        ("deps.lock.json", lambda d: d["packages"][0].pop("sha256")),
        ("deps.lock.json", lambda d: d["packages"].pop()),
        (
            "deps.lock.json",
            lambda d: d["packages"][0].update(ecosystem=d["packages"][1]["ecosystem"]),
        ),
        ("deps.lock.json", lambda d: d["packages"][0].update(ecosystem=[])),
    ],
)
def test_bad_manifest(bundle, edit, name, mutate):
    edit(name, mutate)
    result = evaluate(bundle)
    assert result["exit_code"] == 2
    assert [f["subject"] for f in result["findings"]] == [name]


def test_semantic_order_and_formatting(bundle, edit):
    edit("deps.lock.json", lambda d: d["packages"].reverse())
    edit("mcp.json", lambda d: d["mcp"]["permissions"].reverse())
    assert evaluate(bundle)["verdict"] == "PASS"


@pytest.mark.parametrize("file,limit", [("weights.bin", 1024**2), ("model.json", 65536)])
def test_size_limits(bundle, file, limit):
    (bundle / file).write_bytes(b"x" * (limit + 1))
    result = evaluate(bundle)
    assert result["exit_code"] == 1
    assert result["findings"][0]["rule_id"] == "AI-07"
    assert file not in result["inputs"]


@pytest.mark.parametrize("kind", ["symlink", "fifo", "directory", "extra", "root"])
def test_unsafe_entries(bundle, tmp_path, kind):
    target = bundle / "weights.bin"
    if kind == "root":
        link = tmp_path / "link"
        link.symlink_to(bundle)
        bundle = link
    elif kind == "extra":
        (bundle / "unexpected").touch()
    else:
        target.unlink()
        if kind == "symlink":
            target.symlink_to("../other")
        elif kind == "directory":
            target.mkdir()
        else:
            os.mkfifo(target)
    result = evaluate(bundle)
    assert result["verdict"] == "FAIL"
    assert [f["rule_id"] for f in result["findings"]] == ["AI-07"]


def test_broken_trust_never_defaults_to_candidate(bundle, tmp_path, monkeypatch):
    trust = tmp_path / "invalid"
    trust.mkdir()
    (trust / "builder.pem").write_bytes(b"bad")
    (trust / "baseline.json").write_text(json.dumps({"schema": 1}))
    monkeypatch.setattr(inputs, "TRUST", trust)
    result = evaluate(bundle)
    assert result["exit_code"] == 2
    assert result["signature"] == "unknown"
    assert {f["subject"] for f in result["findings"]} == {"baseline.json", "builder.pem"}


@pytest.mark.parametrize("bad_pin", ["latest", None, "1.02.3"])
def test_partial_baseline_is_never_trusted(bad_pin):
    policy = json.loads((inputs.TRUST / "baseline.json").read_bytes())
    policy["packages"][0]["version"] = bad_pin
    with pytest.raises(inputs.Invalid):
        inputs.baseline(json.dumps(policy).encode())
