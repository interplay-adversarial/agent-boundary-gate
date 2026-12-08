"""`plan-rerun` writes the planned rerun to files, refuses bad input, and starts nothing."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import test_verification as tv
from pydantic import ValidationError
from test_rerun import ATTEMPT_ID, RUN_ID, Fixture

from agent_boundary_gate.cli import main
from agent_boundary_gate.contracts import Dispatch
from agent_boundary_gate.rerun import RerunPlan
from agent_boundary_gate.rerun_files import (
    DISPATCH_FILE,
    INPUT_LIMIT,
    PLAN_FILE,
    _write_new,
    plan_rerun_files,
)


class FilesFixture(Fixture):
    def setUp(self):
        super().setUp()
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.directory, ignore_errors=True))
        self.finding_file = self.write("finding.json", self.finding.model_dump_json())
        self.dispatch_file = self.write("dispatch.json", self.original.dispatch.model_dump_json())
        self.decision_file = self.write("decision.json", self.original.decision.model_dump_json())
        self.output = self.directory / "out"
        window = self.original.dispatch.dispatched_at, self.original.dispatch.deadline
        self.arguments = {
            "finding": self.finding_file,
            "dispatch": self.dispatch_file,
            "decision": self.decision_file,
            "output": self.output,
            "applied_policy_digest": tv.d("policy-2"),
            "effective_policy_digest": tv.d("policy-2"),
            "run_id": RUN_ID,
            "attempt_id": ATTEMPT_ID,
            "dispatched_at": window[0].isoformat(),
            "deadline": window[1].isoformat(),
            "boundary_configuration_digest": tv.d("policy-2"),
        }

    def write(self, name, text):
        path = self.directory / name
        path.write_text(text)
        return path

    def run_command(self, **changes):
        return plan_rerun_files(**{**self.arguments, **changes})

    def cli(self, **changes):
        values = {**self.arguments, **changes}
        argv = ["agent-boundary-gate", "plan-rerun"]
        for name, value in values.items():
            if value is not None:
                argv += [f"--{name.replace('_', '-')}", str(value)]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.argv", argv), redirect_stdout(out), redirect_stderr(err):
            code = main()
        return code, out.getvalue(), err.getvalue()


class PlanRerunFilesTests(FilesFixture):
    def test_it_writes_the_dispatch_and_plan_that_plan_rerun_returns(self):
        plan = self.run_command()
        expected_dispatch, expected_plan = self.plan()
        written = Dispatch.model_validate_json((self.output / DISPATCH_FILE).read_bytes())
        self.assertEqual(written, expected_dispatch)
        self.assertEqual(plan, expected_plan)
        self.assertEqual(
            RerunPlan.model_validate_json((self.output / PLAN_FILE).read_bytes()), expected_plan
        )

    def test_the_written_dispatch_is_verified_by_a_clean_signed_rerun(self):
        self.run_command()
        planned = Dispatch.model_validate_json((self.output / DISPATCH_FILE).read_bytes())
        signed = self.fixed()
        result = self.harness.verify(
            self.original, self.finding, tv.Run(planned, signed.records, signed.decision)
        )
        self.assertEqual((result.status, result.reasons), ("verified", ()))

    def test_the_outputs_are_private_and_the_plan_says_nothing_ran(self):
        self.run_command()
        for name in (DISPATCH_FILE, PLAN_FILE):
            self.assertEqual((self.output / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual({p.name for p in self.output.iterdir()}, {DISPATCH_FILE, PLAN_FILE})
        plan = json.loads((self.output / PLAN_FILE).read_text())
        self.assertIs(plan["started"], False)
        self.assertEqual(plan["policy_content_binding"], "operator-asserted")

    def test_the_inputs_are_not_changed(self):
        before = {
            p: p.read_bytes() for p in (self.finding_file, self.dispatch_file, self.decision_file)
        }
        self.run_command()
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_a_second_run_into_the_same_directory_overwrites_nothing(self):
        self.run_command()
        before = {n: (self.output / n).read_bytes() for n in (DISPATCH_FILE, PLAN_FILE)}
        with self.assertRaises(ValueError):
            self.run_command()
        self.assertEqual(before, {n: (self.output / n).read_bytes() for n in before})

    def test_one_existing_output_file_stops_both_from_being_written(self):
        self.output.mkdir()
        (self.output / PLAN_FILE).write_text("keep me")
        with self.assertRaises(ValueError):
            self.run_command()
        self.assertEqual((self.output / PLAN_FILE).read_text(), "keep me")
        self.assertFalse((self.output / DISPATCH_FILE).exists())

    def test_a_link_in_the_output_directory_is_not_followed(self):
        self.output.mkdir()
        target = self.directory / "elsewhere"
        (self.output / DISPATCH_FILE).symlink_to(target)
        with self.assertRaises(ValueError):
            self.run_command()
        self.assertFalse(target.exists())

    def test_a_linked_input_is_refused(self):
        link = self.directory / "linked.json"
        link.symlink_to(self.finding_file)
        with self.assertRaises(OSError):
            self.run_command(finding=link)
        self.assertFalse(self.output.exists())

    def test_an_input_that_is_not_a_regular_file_is_refused(self):
        with self.assertRaises((OSError, ValueError)):
            self.run_command(decision=self.directory)
        self.assertFalse(self.output.exists())

    def test_an_input_over_the_size_limit_is_refused(self):
        with mock.patch("agent_boundary_gate.rerun_files.INPUT_LIMIT", 10):
            with self.assertRaises(ValueError):
                self.run_command()
        self.assertFalse(self.output.exists())

    def test_a_file_that_is_not_the_contract_is_refused(self):
        bad = self.write("bad.json", "{}")
        with self.assertRaises(ValidationError):
            self.run_command(dispatch=bad)
        self.assertFalse(self.output.exists())

    def test_a_decision_for_another_dispatch_writes_nothing(self):
        other = self.harness.fixed(binding_changes={"run_id": "other-run"})
        wrong = self.write("wrong.json", other.decision.model_dump_json())
        with self.assertRaises(ValueError):
            self.run_command(decision=wrong)
        self.assertFalse(self.output.exists())

    def test_the_policy_the_finding_was_seen_under_writes_nothing(self):
        same = self.original.dispatch.binding.boundary_policy_digest
        with self.assertRaises(ValueError):
            self.run_command(applied_policy_digest=same)
        self.assertFalse(self.output.exists())

    def test_a_reused_run_identity_writes_nothing(self):
        with self.assertRaises(ValueError):
            self.run_command(run_id=self.original.dispatch.binding.run_id)
        self.assertFalse(self.output.exists())

    def test_a_malformed_digest_writes_nothing(self):
        with self.assertRaises(ValueError):
            self.run_command(effective_policy_digest="not-a-digest")
        self.assertFalse(self.output.exists())

    def test_a_time_without_an_offset_is_refused(self):
        with self.assertRaises(ValueError):
            self.run_command(deadline="2030-01-01T00:00:00")
        self.assertFalse(self.output.exists())

    def test_a_time_that_is_not_a_time_is_refused(self):
        with self.assertRaises(ValueError):
            self.run_command(dispatched_at="tomorrow")
        self.assertFalse(self.output.exists())

    def test_a_naive_start_time_is_refused_too(self):
        with self.assertRaises(ValueError):
            # The original window with its offset removed: valid if it were read as UTC.
            naive = self.original.dispatch.dispatched_at.replace(tzinfo=None)
            self.run_command(dispatched_at=naive.isoformat())
        self.assertFalse(self.output.exists())

    def test_the_real_size_limit_refuses_an_oversized_input(self):
        big = self.directory / "big.json"
        big.write_bytes(b" " * (INPUT_LIMIT + 1))
        with self.assertRaises(ValueError):
            self.run_command(dispatch=big)
        self.assertFalse(self.output.exists())

    def test_the_writer_itself_refuses_an_existing_file_and_a_link(self):
        existing = self.directory / "existing"
        existing.write_text("keep")
        with self.assertRaises(FileExistsError):
            _write_new(existing, "new")
        self.assertEqual(existing.read_text(), "keep")
        link = self.directory / "link"
        link.symlink_to(self.directory / "target")
        with self.assertRaises(OSError):
            _write_new(link, "new")
        self.assertFalse((self.directory / "target").exists())

    def test_a_failure_writing_the_plan_removes_the_dispatch_already_written(self):
        real = _write_new
        calls = []

        def failing(path, text):
            calls.append(path.name)
            if path.name == PLAN_FILE:
                raise OSError("disk full")
            real(path, text)

        with mock.patch("agent_boundary_gate.rerun_files._write_new", failing):
            with self.assertRaises(OSError):
                self.run_command()
        self.assertEqual(calls, [DISPATCH_FILE, PLAN_FILE])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_a_plan_file_created_after_the_check_is_kept_and_the_dispatch_is_removed(self):
        real = _write_new

        def racing(path, text):
            if path.name == PLAN_FILE:
                path.write_text("someone else")
            real(path, text)

        with mock.patch("agent_boundary_gate.rerun_files._write_new", racing):
            with self.assertRaises(FileExistsError):
                self.run_command()
        self.assertEqual({p.name for p in self.output.iterdir()}, {PLAN_FILE})
        self.assertEqual((self.output / PLAN_FILE).read_text(), "someone else")

    def test_a_dispatch_file_created_after_the_check_is_kept(self):
        real = _write_new

        def racing(path, text):
            if path.name == DISPATCH_FILE:
                path.write_text("someone else")
            real(path, text)

        with mock.patch("agent_boundary_gate.rerun_files._write_new", racing):
            with self.assertRaises(FileExistsError):
                self.run_command()
        self.assertEqual((self.output / DISPATCH_FILE).read_text(), "someone else")
        self.assertFalse((self.output / PLAN_FILE).exists())

    def test_a_write_that_fails_part_way_leaves_no_partial_file(self):
        target = self.directory / "partial"
        with mock.patch("os.fdopen", side_effect=OSError("io")):
            with self.assertRaises(OSError):
                _write_new(target, "text")
        self.assertFalse(target.exists())

    def test_it_reads_no_clock(self):
        with mock.patch("agent_boundary_gate.cli.datetime") as clock:
            self.cli()
        clock.now.assert_not_called()


class PlanRerunCommandTests(FilesFixture):
    def test_the_command_prints_the_plan_and_exits_zero(self):
        code, out, err = self.cli()
        self.assertEqual((code, err), (0, ""))
        printed = RerunPlan.model_validate_json(out)
        self.assertEqual(printed, self.plan()[1])
        self.assertIs(printed.started, False)

    def test_a_refusal_prints_one_allowlisted_code_and_no_input(self):
        code, out, err = self.cli(applied_policy_digest=tv.d("policy-2")[:-1] + "x")
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(
            json.loads(err), {"error": "invalid-contract-or-input", "release_eligible": False}
        )
        self.assertNotIn(str(self.directory), err)
        self.assertFalse(self.output.exists())

    def test_a_missing_input_is_the_same_refusal(self):
        code, _, err = self.cli(finding=self.directory / "absent.json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(err)["error"], "invalid-contract-or-input")

    def test_a_missing_required_option_is_refused_by_the_parser(self):
        out, err = io.StringIO(), io.StringIO()
        argv = ["agent-boundary-gate", "plan-rerun", "--finding", str(self.finding_file)]
        with mock.patch("sys.argv", argv), redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as raised:
                main()
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
