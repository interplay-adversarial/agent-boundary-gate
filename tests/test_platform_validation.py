"""The prover wrapper passes only a clean, covered, pinned `within_boundary` verdict."""

import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError
from test_mitigation import BACKEND, BASE, denying, narrowing

from agent_boundary_gate import platform_validation
from agent_boundary_gate.evidence import json_bytes
from agent_boundary_gate.mitigation import PolicyDocument
from agent_boundary_gate.platform_validation import PlatformValidation, validate_with_prover

BASE_DOC = PolicyDocument.of(BASE)
EGRESS = BACKEND.render(narrowing(("192.0.2.9", 9090)), BASE_DOC)
FILES = BACKEND.render(denying("/var/data/cache"), BASE_DOC)
OK_DOMAINS = ["filesystem", "network_l4", "network_rest", "process", "landlock"]


def ok_output(domains=None):
    return json.dumps(
        {
            "result": "within_boundary",
            "coverage": {"domains": OK_DOMAINS if domains is None else domains},
        }
    )


class ProverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.record = self.dir / "record"
        self.record.mkdir()

    def prover(self, *, output=None, code=0, body="", name="prover"):
        """A stand-in executable that records what it was given, then prints and exits."""
        out = ok_output() if output is None else output
        script = f"""#!/bin/sh
printf '%s\\n' "$0" "$@" > {self.record}/argv
cp "$2" {self.record}/candidate
cp "$4" {self.record}/boundary
env > {self.record}/env
ls -l "$0" > {self.record}/mode
{body}
printf '%s' '{out}'
exit {code}
"""
        path = self.dir / name
        path.write_text(script)
        path.chmod(0o700)
        return path

    def run_prover(self, path, artifact=EGRESS, base=BASE_DOC, **kw):
        digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        return validate_with_prover(
            artifact,
            base,
            executable=path,
            executable_digest=kw.pop("executable_digest", digest),
            **kw,
        )

    def reasons(self, result):
        self.assertEqual(result.status, "not-within-boundary")
        return result.reasons

    def test_a_covered_within_boundary_verdict_passes(self):
        result = self.run_prover(self.prover())
        self.assertEqual((result.status, result.reasons), ("within-boundary", ()))
        self.assertEqual(result.validated_by, "openshell-prover")
        self.assertEqual(result.artifact_content_digest, EGRESS.content_digest)
        self.assertEqual(result.base_content_digest, BASE_DOC.content_digest)
        self.assertEqual(result.coverage_domains, tuple(sorted(OK_DOMAINS)))
        self.assertIs(result.enforcement_checked, False)
        self.assertIs(result.release_eligible, False)

    def test_the_prover_gets_the_candidate_and_the_base_in_the_documented_form(self):
        path = self.prover()
        self.run_prover(path)
        argv = (self.record / "argv").read_text().splitlines()
        self.assertEqual(
            [argv[1], argv[3], argv[5], argv[6]], ["check", "--boundary", "--output", "json"]
        )
        self.assertEqual((self.record / "candidate").read_text(), EGRESS.content)
        self.assertEqual((self.record / "boundary").read_bytes(), json_bytes(BASE))

    def test_the_hashed_bytes_run_from_a_private_snapshot(self):
        path = self.prover()
        self.run_prover(path)
        ran = (self.record / "argv").read_text().splitlines()[0]
        self.assertNotEqual(ran, str(path))
        self.assertFalse(Path(ran).exists())
        # Read and execute for the owner only, so nothing else can rewrite it.
        self.assertTrue((self.record / "mode").read_text().startswith("-r-x------"))

    def test_the_prover_sees_a_minimal_environment(self):
        os.environ["GATE_SECRET_SENTINEL"] = "do-not-leak"
        self.addCleanup(os.environ.pop, "GATE_SECRET_SENTINEL", None)
        self.run_prover(self.prover())
        seen = (self.record / "env").read_text()
        self.assertNotIn("GATE_SECRET_SENTINEL", seen)
        self.assertNotIn("do-not-leak", seen)

    def test_each_exit_code_has_its_reason(self):
        for code, reason in (
            (1, "exceeds-boundary"),
            (2, "prover-error"),
            (3, "unsupported-or-inconclusive"),
            (4, "unexpected-exit"),
            (127, "unexpected-exit"),
        ):
            with self.subTest(code=code):
                result = self.run_prover(self.prover(code=code))
                self.assertEqual(self.reasons(result), (reason,))

    def test_an_exit_zero_that_does_not_say_within_boundary_fails(self):
        for output in (
            json.dumps({"result": "exceeds_boundary", "coverage": {"domains": OK_DOMAINS}}),
            json.dumps({"coverage": {"domains": OK_DOMAINS}}),
            json.dumps({"result": ["within_boundary"], "coverage": {"domains": OK_DOMAINS}}),
        ):
            with self.subTest(output=output):
                result = self.run_prover(self.prover(output=output))
                self.assertEqual(self.reasons(result), ("result-mismatch",))

    def test_unreadable_output_fails(self):
        for output in ("not json", "[]", "", '"within_boundary"'):
            with self.subTest(output=output):
                result = self.run_prover(self.prover(output=output))
                self.assertEqual(self.reasons(result), ("output-not-json",))

    def test_coverage_must_include_the_areas_the_artifact_changed(self):
        no_network = ok_output(["filesystem", "process"])
        self.assertEqual(
            self.reasons(self.run_prover(self.prover(output=no_network))),
            ("coverage-incomplete",),
        )
        no_files = ok_output(["network_l4"])
        self.assertEqual(
            self.reasons(self.run_prover(self.prover(output=no_files), artifact=FILES)),
            ("coverage-incomplete",),
        )
        self.assertEqual(
            self.run_prover(self.prover(output=no_files), artifact=EGRESS).status, "within-boundary"
        )
        for bad in ({"domains": "network_l4"}, {}, None, ["network_l4"], {"domains": [1, None]}):
            with self.subTest(coverage=bad):
                output = json.dumps({"result": "within_boundary", "coverage": bad})
                self.assertEqual(
                    self.reasons(self.run_prover(self.prover(output=output))),
                    ("coverage-incomplete",),
                )

    def test_a_change_with_no_known_domain_cannot_be_covered_and_does_not_raise(self):
        mapping = platform_validation._DOMAIN_FOR_ACTION
        saved = dict(mapping)
        self.addCleanup(lambda: (mapping.clear(), mapping.update(saved)))
        del mapping["remove-endpoint"]
        result = self.run_prover(self.prover())
        self.assertEqual(self.reasons(result), ("coverage-incomplete",))

    def test_a_missing_wrong_or_special_prover_is_refused_before_it_runs(self):
        path = self.prover()
        wrong = self.run_prover(path, executable_digest="sha256:" + "0" * 64)
        self.assertEqual(self.reasons(wrong), ("prover-digest-mismatch",))
        self.assertFalse((self.record / "argv").exists())
        for name, make in (
            ("missing", lambda p: None),
            ("symlink", lambda p: p.symlink_to(path)),
            ("fifo", os.mkfifo),
        ):
            with self.subTest(name):
                special = self.dir / name
                make(special)
                result = validate_with_prover(
                    EGRESS,
                    BASE_DOC,
                    executable=special,
                    executable_digest="sha256:" + "1" * 64,
                    timeout_seconds=5,
                )
                self.assertEqual(self.reasons(result), ("prover-unreadable",))

    def test_a_slow_or_noisy_prover_is_stopped(self):
        slow = self.prover(body="sleep 30")
        self.assertEqual(
            self.reasons(self.run_prover(slow, timeout_seconds=1)), ("prover-timeout",)
        )
        noisy = self.prover(body="head -c 200000 /dev/zero | tr '\\0' 'x'", name="noisy")
        self.assertEqual(self.reasons(self.run_prover(noisy)), ("prover-output-limit",))

    def test_malformed_arguments_and_a_foreign_artifact_raise(self):
        path = self.prover()
        for changes in (
            {"executable_digest": "sha256:short"},
            {"timeout_seconds": 0},
            {"timeout_seconds": 61},
            {"timeout_seconds": True},
            {"timeout_seconds": float("nan")},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_prover(path, **changes)
        other = PolicyDocument.of({**BASE, "version": 2})
        with self.assertRaises(ValueError):
            self.run_prover(path, base=other)

    def test_the_record_is_consistent_and_frozen(self):
        passed = self.run_prover(self.prover())
        values = {**passed.model_dump(), "reasons": ("prover-error",)}
        with self.assertRaises(ValidationError):
            PlatformValidation(**values)
        values = {**passed.model_dump(), "status": "not-within-boundary"}
        with self.assertRaises(ValidationError):
            PlatformValidation(**values)
        with self.assertRaises(ValidationError):
            PlatformValidation(**{**passed.model_dump(), "enforcement_checked": True})
        with self.assertRaises(ValidationError):
            passed.status = "not-within-boundary"

    def test_the_snapshot_is_not_left_behind_and_the_input_is_unchanged(self):
        path = self.prover()
        before = path.read_bytes()
        self.run_prover(path)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)


class SeparationTests(unittest.TestCase):
    def test_nothing_that_decides_imports_the_wrapper(self):
        source = Path(platform_validation.__file__)
        for decider in ("gate_policy.py", "findings.py", "verification.py", "catalog.py"):
            text = source.with_name(decider).read_text()
            self.assertNotIn("platform_validation", text, decider)


if __name__ == "__main__":
    unittest.main()
