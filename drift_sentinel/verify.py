"""Evaluate untrusted bundle bytes against the checkout's fixed trust root."""

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from . import inputs

RULES = {
    "AI-01": ("Model drift", "Restore the approved model and revision."),
    "AI-02": ("Prompt or policy drift", "Restore the approved text bytes."),
    "AI-03": ("Tool drift", "Restore the approved server and permissions."),
    "AI-04": ("Dependency drift", "Restore the approved packages and exact pins."),
    "AI-05": ("Provenance conflict", "Obtain the correct signed inventory from the builder."),
    "AI-06": ("Insufficient evidence", "Supply complete evidence and a working verifier."),
    "AI-07": ("Unsafe bundle", "Supply only the expected bounded regular files."),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_signature(key, record, signature):
    """Distinguish a rejected signature from a verifier that could not run."""
    if len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory() as folder:
        for name, data in (("builder.pem", key), ("aibom.json", record), ("aibom.sig", signature)):
            (Path(folder) / name).write_bytes(data)
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                "builder.pem",
                "-rawin",
                "-in",
                "aibom.json",
                "-sigfile",
                "aibom.sig",
            ],
            cwd=folder,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
        )
    if result.returncode == 0:
        return True
    if b"Signature Verification Failure" in result.stdout:
        return False
    raise OSError("Verifier unavailable")


class Evaluation:
    def __init__(self):
        self.findings = {}
        self.files = {}
        self.measured = {}
        self.policy = None
        self.key = None
        self.baseline_hash = None
        self.signature = "unknown"
        self.verified = 0

    def add(self, rule, subject, field, reason, expected=None, observed=None):
        self.findings[rule, subject, field] = {
            "rule_id": rule,
            "subject": subject,
            "field": field,
            "expected": expected,
            "observed": observed,
            "reason": reason,
            "remediation": RULES[rule][1],
        }

    def load_trust(self):
        try:
            with inputs.directory(inputs.TRUST) as fd:
                try:
                    raw = inputs.read_file(fd, "baseline.json")
                    self.baseline_hash = digest(raw)
                    self.policy = inputs.baseline(raw)
                except (inputs.UnsafeInput, OSError, ValueError):
                    self.add("AI-06", "baseline.json", "policy", "Invalid trust baseline")
                try:
                    self.key = inputs.public_key(inputs.read_file(fd, "builder.pem"))
                except (inputs.UnsafeInput, OSError, ValueError):
                    self.add("AI-06", "builder.pem", "key", "Invalid trust key")
        except (inputs.UnsafeInput, OSError):
            self.add("AI-06", "trust", "directory", "Trust directory unavailable")

    def read_entry(self, fd, name):
        try:
            self.files[name] = inputs.read_file(fd, name)
        except inputs.UnsafeInput:
            self.add("AI-07", name, "file", "Unsafe type or size")
        except OSError:
            self.add("AI-06", name, "file", "File missing or unreadable")

    def inventory(self, bundle):
        try:
            with inputs.directory(bundle) as fd:
                with os.scandir(fd) as entries:
                    if any(entry.name not in inputs.FILES for entry in entries):
                        self.add("AI-07", "bundle", "inventory", "Unexpected file")
                for name in sorted(inputs.FILES):
                    self.read_entry(fd, name)
        except inputs.UnsafeInput:
            self.add("AI-07", "bundle", "directory", "Unsafe bundle path")
        except OSError:
            self.add("AI-06", "bundle", "directory", "Bundle unavailable")

    def manifests(self):
        for name, (kind, rule) in inputs.MANIFESTS.items():
            if name not in self.files:
                continue
            try:
                actual = inputs.manifest(self.files[name], kind)
            except inputs.Invalid as exc:
                self.add("AI-06", name, exc.field, "Invalid manifest document")
                continue
            for field in actual.invalid:
                self.add("AI-06", name, field, "Missing or invalid manifest data")
            for field in actual.unpinned:
                expected = self.policy[kind][field] if self.policy else None
                self.add(rule, name, field, "Pin must be exact", expected, "unpinned")
            if self.policy:
                for field, value in actual.values.items():
                    expected = self.policy[kind][field]
                    if value != expected:
                        self.add(
                            rule, name, field, "Manifest differs from approval", expected, value
                        )

    def check_subjects(self, record):
        """Only consume authenticated claims. Do not double-count changed bytes."""
        name = "aibom.json"
        doc = inputs.document(record, {"release", "subjects"})
        release_matches = self.policy is not None and doc["release"] == self.policy["release"]
        if self.policy and not release_matches:
            self.add(
                "AI-05",
                name,
                "release",
                "Wrong signed release",
                self.policy["release"],
                doc["release"],
            )
        if not isinstance(doc["subjects"], list):
            raise inputs.Invalid("subjects")
        expected = inputs.pins(self.policy) if self.policy else {}
        seen = set()
        for item in doc["subjects"]:
            file = item.get("file") if isinstance(item, dict) else None
            if not isinstance(file, str):
                self.add("AI-06", name, "subjects.file", "Invalid subject identity")
                continue
            if file not in inputs.PAYLOADS or file in seen:
                self.add("AI-05", name, "subjects", "Duplicate or unexpected subject")
                continue
            seen.add(file)
            prefix = f"subjects[{file}]."
            field = prefix + "sha256"
            try:
                inputs.fields(item, {"file", "sha256"}, prefix)
                inputs.validate(item["sha256"], inputs.DIGEST, field)
            except inputs.Invalid as exc:
                self.add("AI-06", name, exc.field, "Incomplete signed subject", expected.get(file))
                continue
            if file in expected and item["sha256"] != expected[file]:
                self.add(
                    "AI-05",
                    name,
                    field,
                    "Signed digest conflicts with approval",
                    expected[file],
                    item["sha256"],
                )
            elif release_matches and self.measured.get(file) == expected[file]:
                self.verified += 1
        for file in inputs.PAYLOADS.keys() - seen:
            self.add("AI-06", name, f"subjects[{file}]", "Missing signed subject")

    def provenance(self):
        record = self.files.get("aibom.json")
        signature = self.files.get("aibom.sig")
        if signature is None or record is None or self.key is None:
            return
        try:
            valid = verify_signature(self.key, record, signature)
        except (OSError, subprocess.SubprocessError):
            self.add("AI-06", "aibom.sig", "signature", "Verifier unavailable")
            return
        self.signature = "verified" if valid else "invalid"
        if not valid:
            self.add("AI-05", "aibom.sig", "signature", "Signature rejected", "verified", "invalid")
            return
        try:
            self.check_subjects(record)
        except inputs.Invalid as exc:
            self.add("AI-06", "aibom.json", exc.field, "Invalid signed inventory")

    def run(self, bundle):
        self.load_trust()
        self.inventory(bundle)
        self.manifests()
        self.measured = {name: digest(data) for name, data in self.files.items()}
        if self.policy:
            for name, expected in inputs.pins(self.policy).items():
                if name in self.measured and self.measured[name] != expected:
                    self.add(
                        inputs.PAYLOADS[name],
                        name,
                        "sha256",
                        "Payload digest changed",
                        expected,
                        self.measured[name],
                    )
        self.provenance()
        if not self.findings and self.verified != len(inputs.PAYLOADS):
            self.add("AI-06", "bundle", "coverage", "Incomplete payload verification")
        findings = [self.findings[k] for k in sorted(self.findings)]
        code = 0
        if findings:
            code = 1 if any(f["rule_id"] != "AI-06" for f in findings) else 2
        return {
            "schema": 1,
            "release": self.policy["release"] if self.policy else None,
            "baseline_sha256": self.baseline_hash,
            "key_sha256": digest(self.key) if self.key else None,
            "inputs": self.measured,
            "signature": self.signature,
            "verified_payloads": self.verified,
            "verdict": ("PASS", "FAIL", "INCONCLUSIVE")[code],
            "exit_code": code,
            "findings": findings,
        }


def evaluate(bundle):
    return Evaluation().run(bundle)
