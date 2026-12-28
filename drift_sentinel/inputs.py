"""Closed schemas and bounded reads for the release-1 input format."""

import base64
import errno
import json
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

TRUST = Path(__file__).resolve().parents[1] / "trust"
PACKAGES = {"pypi": "python.blob", "npm": "javascript.blob"}
PAYLOADS = {
    "weights.bin": "AI-01",
    "prompt.txt": "AI-02",
    "policy.txt": "AI-02",
    "server.bin": "AI-03",
    **dict.fromkeys(PACKAGES.values(), "AI-04"),
}
MANIFESTS = {
    "model.json": ("model", "AI-01"),
    "mcp.json": ("mcp", "AI-03"),
    "deps.lock.json": ("packages", "AI-04"),
}
FILES = set(PAYLOADS) | set(MANIFESTS) | {"aibom.json", "aibom.sig"}
NAME = re.compile(r"[a-z][a-z0-9.:-]{0,63}")
DIGEST = re.compile(r"[a-f0-9]{64}")
REVISION = re.compile(r"[a-f0-9]{40}")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")


class UnsafeInput(Exception):
    """The entry is outside the allowed file types or size bounds."""


class Invalid(ValueError):
    """Only schema-defined labels may be included in this exception."""

    def __init__(self, field="schema"):
        super().__init__(field)
        self.field = field


@contextmanager
def directory(path):
    # Walk via descriptors so even an intermediate symlink cannot redirect reads.
    path = path.absolute()
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeInput from None
                raise
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_file(directory_fd, name):
    """Read a fixed basename once. Never wait for a pipe or follow a link."""
    limit = 1024 * 1024 if name in PAYLOADS else 64 * 1024
    if not stat.S_ISREG(os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode):
        raise UnsafeInput
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafeInput
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise UnsafeInput
    return data


def public_key(data):
    # The only accepted key is one PEM-encoded Ed25519 SubjectPublicKeyInfo.
    lines = data.splitlines()
    if (
        len(lines) != 3
        or lines[0] != b"-----BEGIN PUBLIC KEY-----"
        or lines[2] != b"-----END PUBLIC KEY-----"
    ):
        raise Invalid()
    der = base64.b64decode(lines[1], validate=True)
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise Invalid()
    return data


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Invalid()
    return result


def _reject_number(_):
    raise Invalid()


def fields(obj, required, prefix=""):
    if not isinstance(obj, dict) or obj.keys() - required:
        raise Invalid(prefix or "schema")
    missing = required - obj.keys()
    if missing:
        raise Invalid(prefix + min(missing))


def _decode(data):
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_number,
            # Floats are invalid in every field. Keep the error local to that field.
            parse_float=lambda _: None,
        )
    except (ValueError, RecursionError):
        raise Invalid() from None
    if not isinstance(obj, dict) or type(obj.get("schema")) is not int or obj["schema"] != 1:
        raise Invalid()
    return obj


def document(data, required):
    obj = _decode(data)
    fields(obj, required | {"schema"})
    if "release" in required and (type(obj["release"]) is not int or obj["release"] < 1):
        raise Invalid("release")
    return obj


def validate(value, pattern, field):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Invalid(field)


@dataclass
class Manifest:
    """Only validated values and schema-defined labels can reach the report."""

    values: dict[str, str | list[str]] = field(default_factory=dict)
    invalid: set[str] = field(default_factory=set)
    unpinned: set[str] = field(default_factory=set)


def _component(result, record, kind, prefix=""):
    if not isinstance(record, dict):
        result.invalid.add(kind)
        return
    pin = "revision" if kind == "model" else "version"
    patterns = {"name": NAME, "sha256": DIGEST, pin: REVISION if kind == "model" else VERSION}
    allowed = set(patterns)
    if kind == "packages":
        allowed.add("ecosystem")
    if kind == "mcp":
        allowed.add("permissions")
        permissions = record.get("permissions")
        if (
            isinstance(permissions, list)
            and all(isinstance(item, str) and NAME.fullmatch(item) for item in permissions)
            and len(permissions) == len(set(permissions))
        ):
            result.values["permissions"] = sorted(permissions)
        else:
            result.invalid.add("permissions")
    if record.keys() - allowed:
        result.invalid.add(prefix + "schema")
    for key, pattern in patterns.items():
        value = record.get(key)
        if isinstance(value, str) and pattern.fullmatch(value):
            result.values[prefix + key] = value
        elif key == pin and isinstance(value, str):
            result.unpinned.add(prefix + key)
        else:
            result.invalid.add(prefix + key)


def normalize(kind, value):
    result = Manifest()
    if kind != "packages":
        _component(result, value, kind)
        return result
    if not isinstance(value, list):
        result.invalid.add("packages")
        return result

    # Compare every unambiguous identity. Never let list order choose a duplicate.
    groups = {ecosystem: [] for ecosystem in PACKAGES}
    for record in value:
        ecosystem = record.get("ecosystem") if isinstance(record, dict) else None
        if not isinstance(ecosystem, str) or ecosystem not in groups:
            result.invalid.add("ecosystem")
        else:
            groups[ecosystem].append(record)
    for ecosystem, records in groups.items():
        if len(records) != 1:
            result.invalid.add("ecosystem")
            continue
        _component(result, records[0], kind, f"packages[{ecosystem}].")
    return result


def manifest(data, kind):
    obj = _decode(data)
    result = normalize(kind, obj.get(kind))
    if obj.keys() - {"schema", kind}:
        result.invalid.add("schema")
    return result


def baseline(data):
    policy = document(
        data, {"release", "model", "mcp", "packages", "prompt_sha256", "policy_sha256"}
    )
    for name in ("prompt_sha256", "policy_sha256"):
        validate(policy[name], DIGEST, name)
    for kind, _ in MANIFESTS.values():
        component = normalize(kind, policy[kind])
        if component.invalid or component.unpinned:
            raise Invalid(kind)
        policy[kind] = component.values
    return policy


def pins(policy):
    return {
        "weights.bin": policy["model"]["sha256"],
        "server.bin": policy["mcp"]["sha256"],
        "prompt.txt": policy["prompt_sha256"],
        "policy.txt": policy["policy_sha256"],
        **{file: policy["packages"][f"packages[{kind}].sha256"] for kind, file in PACKAGES.items()},
    }
