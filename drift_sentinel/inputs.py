"""Closed schemas and bounded reads for the release-1 input format."""

import base64
import errno
import json
import os
import re
import stat
from contextlib import contextmanager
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

    def __init__(self, field="schema", *, forbidden_pin=False):
        super().__init__(field)
        self.field = field
        self.forbidden_pin = forbidden_pin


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


def document(data, required):
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_reject_number,
            parse_float=_reject_number,
        )
    except (ValueError, RecursionError):
        raise Invalid() from None
    fields(obj, required | {"schema"})
    if type(obj["schema"]) is not int or obj["schema"] != 1:
        raise Invalid()
    if "release" in required and (type(obj["release"]) is not int or obj["release"] < 1):
        raise Invalid("release")
    return obj


def validate(value, pattern, field):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Invalid(field)


def _component(record, kind, prefix):
    pin = "revision" if kind == "model" else "version"
    required = {"name", "sha256", pin}
    if kind == "mcp":
        required.add("permissions")
    if kind == "packages":
        required.add("ecosystem")
    fields(record, required, prefix)
    validate(record["name"], NAME, prefix + "name")
    pattern = REVISION if kind == "model" else VERSION
    if isinstance(record[pin], str) and not pattern.fullmatch(record[pin]):
        raise Invalid(prefix + pin, forbidden_pin=True)
    validate(record[pin], pattern, prefix + pin)
    validate(record["sha256"], DIGEST, prefix + "sha256")
    if kind == "mcp":
        permissions = record["permissions"]
        if not isinstance(permissions, list):
            raise Invalid("permissions")
        for item in permissions:
            validate(item, NAME, "permissions")
        if len(permissions) != len(set(permissions)):
            raise Invalid("permissions")
        record["permissions"] = sorted(permissions)
    return {prefix + k: v for k, v in record.items() if k != "ecosystem"}


def normalize(kind, value):
    """Index packages by ecosystem, never by their position in a JSON array."""
    if kind != "packages":
        return _component(value, kind, "")
    if not isinstance(value, list) or len(value) != len(PACKAGES):
        raise Invalid("packages")
    seen = set()
    result = {}
    for record in value:
        ecosystem = record.get("ecosystem") if isinstance(record, dict) else None
        if not isinstance(ecosystem, str) or ecosystem not in PACKAGES or ecosystem in seen:
            raise Invalid("ecosystem")
        seen.add(ecosystem)
        result.update(_component(record, kind, f"packages[{ecosystem}]."))
    return result


def baseline(data):
    policy = document(
        data, {"release", "model", "mcp", "packages", "prompt_sha256", "policy_sha256"}
    )
    for name in ("prompt_sha256", "policy_sha256"):
        validate(policy[name], DIGEST, name)
    for kind, _ in MANIFESTS.values():
        policy[kind] = normalize(kind, policy[kind])
    return policy


def pins(policy):
    return {
        "weights.bin": policy["model"]["sha256"],
        "server.bin": policy["mcp"]["sha256"],
        "prompt.txt": policy["prompt_sha256"],
        "policy.txt": policy["policy_sha256"],
        **{file: policy["packages"][f"packages[{kind}].sha256"] for kind, file in PACKAGES.items()},
    }
