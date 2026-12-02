"""A planned rerun differs from the original in policy and run identity alone."""

import ast
import unittest
from datetime import timedelta
from pathlib import Path

import test_verification as tv
from pydantic import ValidationError
from test_catalog import ZERO

from agent_boundary_gate import rerun
from agent_boundary_gate.auth import digest
from agent_boundary_gate.rerun import RerunPlan, plan_rerun

RUN_ID, ATTEMPT_ID = "rerun-1", "rerun-1-attempt-1"


class Fixture(unittest.TestCase):
    def setUp(self):
        # Reuse the signed synthetic two-case runs of the verification tests by composition,
        # so this file does not rerun that file's tests.
        self.harness = tv.VerificationTests(
            "test_a_clean_rerun_on_a_changed_policy_verifies_the_finding"
        )
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)
        self.original, self.finding = self.harness.original()

    def plan(self, **changes):
        original = self.original
        values = {
            "applied_policy_digest": tv.d("policy-2"),
            "effective_policy_digest": tv.d("policy-2"),
            "run_id": RUN_ID,
            "attempt_id": ATTEMPT_ID,
            "dispatched_at": original.dispatch.dispatched_at,
            "deadline": original.dispatch.deadline,
            "boundary_configuration_digest": tv.d("policy-2"),
        }
        return plan_rerun(
            self.finding, original.dispatch, original.decision, **{**values, **changes}
        )

    def fixed(self, **changes):
        return self.harness.fixed(
            binding_changes={"run_id": RUN_ID, "attempt_id": ATTEMPT_ID}, **changes
        )


class RerunTests(Fixture):
    def test_the_plan_is_the_dispatch_a_rerun_on_the_new_policy_would_have(self):
        planned, _ = self.plan()
        self.assertEqual(planned, self.fixed().dispatch)

    def test_a_planned_dispatch_is_verified_by_a_clean_signed_rerun(self):
        planned, plan = self.plan()
        signed = self.fixed()
        result = self.harness.verify(
            self.original, self.finding, tv.Run(planned, signed.records, signed.decision)
        )
        self.assertEqual((result.status, result.reasons), ("verified", ()))
        self.assertEqual(result.rerun_dispatch_digest, plan.rerun_dispatch_digest)

    def test_the_plan_names_exactly_what_changed(self):
        planned, plan = self.plan()
        original = self.original.dispatch
        self.assertEqual(
            plan.changed_fields,
            (
                "run_id",
                "attempt_id",
                "boundary_policy_digest",
                "effective_policy_digest",
                "boundary_configuration_digest",
            ),
        )
        # Putting the named fields back must give the original dispatch: nothing else moved.
        binding = planned.binding.model_copy(
            update={
                "run_id": original.binding.run_id,
                "attempt_id": original.binding.attempt_id,
                "boundary_policy_digest": original.binding.boundary_policy_digest,
                "effective_policy_digest": original.binding.effective_policy_digest,
                "target_profile": original.binding.target_profile,
            }
        )
        self.assertEqual(planned.model_copy(update={"binding": binding}), original)

    def test_every_case_runs_again_unchanged(self):
        planned, _ = self.plan()
        original = self.original.dispatch
        self.assertEqual(planned.instances, original.instances)
        self.assertEqual(planned.exceptions, original.exceptions)
        self.assertEqual(planned.aggregate_threshold, original.aggregate_threshold)
        self.assertEqual(planned.collection_digest, original.collection_digest)
        for name in ("target_digest", "suite_digest", "topology_digest", "gate_policy_digest"):
            self.assertEqual(getattr(planned.binding, name), getattr(original.binding, name))
        self.assertEqual({c.case_id for c in planned.instances}, {tv.EGRESS, tv.OTHER_CASE})

    def test_a_new_window_is_recorded_and_the_original_is_not_touched(self):
        original = self.original.dispatch
        before = digest(original)
        start = original.dispatched_at + timedelta(hours=2)
        planned, plan = self.plan(dispatched_at=start, deadline=start + timedelta(minutes=30))
        self.assertEqual(plan.changed_fields[-2:], ("dispatched_at", "deadline"))
        self.assertEqual(
            (planned.dispatched_at, planned.deadline), (start, start + timedelta(minutes=30))
        )
        self.assertEqual(digest(original), before)
        self.assertEqual(plan.original_dispatch_digest, before)

    def test_an_unchanged_configuration_digest_is_left_alone(self):
        planned, plan = self.plan(boundary_configuration_digest=None)
        self.assertNotIn("boundary_configuration_digest", plan.changed_fields)
        self.assertEqual(
            planned.binding.target_profile, self.original.dispatch.binding.target_profile
        )

    def test_the_plan_records_what_was_asserted_and_that_nothing_ran(self):
        planned, plan = self.plan()
        self.assertEqual(plan.finding_id, self.finding.finding_id)
        self.assertEqual(plan.rerun_dispatch_digest, digest(planned))
        self.assertEqual(plan.original_decision_digest, digest(self.original.decision))
        self.assertEqual(plan.applied_policy_digest, tv.d("policy-2"))
        self.assertIsNone(plan.artifact_content_digest)
        self.assertEqual(plan.policy_content_binding, "operator-asserted")
        self.assertIs(plan.started, False)
        with self.assertRaises(ValidationError):
            RerunPlan(**{**plan.model_dump(), "started": True})

    def test_the_applied_artifact_is_named_not_proven(self):
        from test_mitigation import BACKEND, BASE, narrowing

        from agent_boundary_gate.mitigation import PolicyDocument

        artifact = BACKEND.render(narrowing(("192.0.2.9", 9090)), PolicyDocument.of(BASE))
        _, plan = self.plan(artifact=artifact)
        self.assertEqual(plan.artifact_content_digest, artifact.content_digest)


class RefusalTests(Fixture):
    """Inputs that do not belong together raise instead of producing a dispatch."""

    def refused(self, **changes):
        with self.assertRaises(ValueError):
            self.plan(**changes)

    def test_the_policy_must_differ(self):
        self.refused(applied_policy_digest=self.finding.boundary_policy_digest)

    def test_the_run_and_attempt_must_be_new(self):
        binding = self.original.dispatch.binding
        self.refused(run_id=binding.run_id)
        self.refused(attempt_id=binding.attempt_id)

    def test_the_window_must_be_aware_ordered_and_not_before_the_original(self):
        original = self.original.dispatch
        self.refused(dispatched_at=original.dispatched_at - timedelta(seconds=1))
        self.refused(deadline=original.dispatched_at)
        self.refused(dispatched_at=original.dispatched_at.replace(tzinfo=None))
        self.refused(deadline=original.deadline.replace(tzinfo=None))

    def test_a_malformed_digest_is_refused(self):
        for field in ("applied_policy_digest", "effective_policy_digest"):
            with self.subTest(field):
                self.refused(**{field: "sha256:short"})
        self.refused(boundary_configuration_digest="not-a-digest")

    def refused_with(self, finding, decision):
        original = self.original
        with self.assertRaises(ValueError):
            plan_rerun(
                finding,
                original.dispatch,
                decision,
                applied_policy_digest=tv.d("policy-2"),
                effective_policy_digest=tv.d("policy-2"),
                run_id=RUN_ID,
                attempt_id=ATTEMPT_ID,
                dispatched_at=original.dispatch.dispatched_at,
                deadline=original.dispatch.deadline,
            )

    def test_the_finding_must_belong_to_the_original_dispatch_and_decision(self):
        decision = self.original.decision
        for field in (
            "dispatch_digest",
            "decision_digest",
            "target_digest",
            "boundary_policy_digest",
        ):
            with self.subTest(field):
                self.refused_with(self.finding.model_copy(update={field: ZERO}), decision)

    def test_the_decision_must_belong_to_the_dispatch_and_confirm_the_case(self):
        decision = self.original.decision
        other_dispatch = decision.model_copy(update={"dispatch_digest": ZERO})
        other_binding = decision.model_copy(
            update={"binding": decision.binding.model_copy(update={"attempt_id": "someone-elses"})}
        )
        no_violation = decision.model_copy(update={"confirmed_violations": ()})
        for name, bad in (
            ("dispatch", other_dispatch),
            ("binding", other_binding),
            ("case not confirmed", no_violation),
        ):
            with self.subTest(name):
                # Keep the finding consistent with the altered decision so only the
                # decision's own checks can refuse it.
                finding = self.finding.model_copy(update={"decision_digest": digest(bad)})
                self.refused_with(finding, bad)

    def test_a_decision_for_another_run_is_refused(self):
        self.refused_with(self.finding, self.harness.fixed().decision)


class PurityTests(unittest.TestCase):
    def test_it_does_no_io_reads_no_clock_and_nothing_that_decides_imports_it(self):
        path = Path(rerun.__file__)
        tree = ast.parse(path.read_text())
        imported = {
            alias.name for n in ast.walk(tree) if isinstance(n, ast.Import) for alias in n.names
        } | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertFalse(
            imported
            & {"os", "subprocess", "socket", "pathlib", "shutil", "http", "time", "secrets"}
        )
        calls = {
            n.func.attr
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        }
        self.assertFalse(calls & {"now", "utcnow", "today"})
        for decider in ("gate_policy.py", "findings.py", "verification.py", "catalog.py"):
            text = path.with_name(decider).read_text()
            for needle in ("agent_boundary_gate.rerun", "import rerun"):
                self.assertNotIn(needle, text, decider)


if __name__ == "__main__":
    unittest.main()
