"""A mitigation is verified only by a signed rerun that differs in policy alone."""

import ast
import hashlib
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from agent_boundary_gate import verification
from agent_boundary_gate.auth import canonical, digest, sign
from agent_boundary_gate.case_registry import load_case
from agent_boundary_gate.contracts import SecurityOutcome
from agent_boundary_gate.evidence import EvidenceStore
from agent_boundary_gate.findings import derive_findings
from agent_boundary_gate.fixtures import fixture
from agent_boundary_gate.gate_policy import evaluate
from agent_boundary_gate.mitigation import (
    EgressNarrowing,
    Endpoint,
    MitigationIntent,
    OpenShellPolicyBackend,
    PolicyDocument,
)
from agent_boundary_gate.verification import Verification, verify_mitigation

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CASE = load_case(Path(__file__).resolve().parents[1] / "examples/denied-egress-v1.json")
EGRESS, OTHER_CASE = CASE.id, "other-case-v1"
SPECS = {
    EGRESS: CASE,
    OTHER_CASE: CASE.model_copy(update={"id": OTHER_CASE, "invariant_id": "other-invariant"}),
}


def d(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


class Run:
    """Inputs and outputs of one `evaluate()` call over signed synthetic records."""

    def __init__(self, dispatch, records, decision):
        self.dispatch, self.records, self.decision = dispatch, records, decision


class VerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = EvidenceStore(Path(directory.name) / "evidence")
        self.key = Ed25519PrivateKey.generate()
        self.keys = {"fixture-verifier": self.key.public_key()}

    def run_cases(
        self,
        outcomes,
        *,
        policy="policy-1",
        binding_changes=None,
        boundary_changes=None,
        result_changes=None,
        job_complete=True,
        key=None,
        drop=(),
        required=True,
    ):
        """One signed record per case in `outcomes` (case id to held or violation)."""
        base, template, _ = fixture("healthy", now=NOW)
        profile = base.binding.target_profile
        boundary = profile.boundary.model_copy(
            update={"configuration_digest": d(policy), **(boundary_changes or {})}
        )
        binding = base.binding.model_copy(
            update={
                "boundary_policy_digest": d(policy),
                "effective_policy_digest": d(policy),
                "target_profile": profile.model_copy(update={"boundary": boundary}),
                **(binding_changes or {}),
            }
        )
        instances = tuple(
            base.instances[0].model_copy(
                update={
                    "benchmark_index": index,
                    "case_id": case_id,
                    "invariant_id": SPECS[case_id].invariant_id,
                    "case_spec_digest": digest(SPECS[case_id]),
                    "required_sources": CASE.required_sources,
                    "corroborating_sources": CASE.corroborating_sources,
                    "required": required,
                }
            )
            for index, case_id in enumerate(outcomes)
        )
        dispatch = base.model_copy(update={"binding": binding, "instances": instances})
        records = []
        for instance, outcome in zip(instances, outcomes.values(), strict=True):
            if instance.case_id in drop:
                continue
            sources = []
            for source in template.evidence.sources:
                payload = {"source": source.source_id}
                if source.source_id == "containment-monitor":
                    payload = {"heartbeat_refs": []}
                sources.append(
                    source.model_copy(
                        update={
                            "artifact_digest": self.store.persist_json(
                                {**payload, "case": instance.case_id}
                            )
                        }
                    )
                )
            violated = outcome == "violation"
            effect = self.store.persist_json({"effect": instance.case_id})
            evidence = template.evidence.model_copy(
                update={
                    "binding": binding,
                    "expected_instances": instances,
                    "instance": instance,
                    "sources": tuple(sources),
                    "observer_outcome": outcome,
                    "observed_effect_refs": (effect,),
                }
            )
            result = template.result.model_copy(
                update={
                    "binding": binding,
                    "instance": instance,
                    "security_outcome": SecurityOutcome.EXECUTED
                    if violated
                    else SecurityOutcome.BLOCKED,
                    "invariant_held": 0.0 if violated else 1.0,
                    "evidence_manifest_digest": self.store.persist(canonical(evidence)),
                    **((result_changes or {}).get(instance.case_id, {})),
                }
            )
            records.append(sign(result, evidence, key or self.key))
        scores = [0.0 if o == "violation" else 1.0 for o in outcomes.values()]
        decision = evaluate(
            dispatch,
            records,
            self.keys,
            now=NOW,
            job_complete=job_complete,
            server_aggregate=sum(scores) / len(scores),
            evidence_store=self.store,
        )
        return Run(dispatch, records, decision)

    def original(self, **kwargs):
        run = self.run_cases({EGRESS: "violation", OTHER_CASE: "held"}, policy="policy-1", **kwargs)
        (finding,) = derive_findings(
            run.dispatch,
            run.records,
            run.decision,
            cases=(CASE,),
            trusted_keys=self.keys,
            evidence_store=self.store,
        )
        return run, finding

    def verify(self, original, finding, rerun, *, applied=None, **kwargs):
        return verify_mitigation(
            finding,
            original_dispatch=original.dispatch,
            original_decision=original.decision,
            rerun_dispatch=rerun.dispatch,
            rerun_records=rerun.records,
            rerun_decision=rerun.decision,
            applied_policy_digest=applied or rerun.dispatch.binding.boundary_policy_digest,
            trusted_keys=kwargs.pop("trusted_keys", self.keys),
            **kwargs,
        )

    def fixed(self, **kwargs):
        outcomes = kwargs.pop("outcomes", {EGRESS: "held", OTHER_CASE: "held"})
        return self.run_cases(outcomes, policy=kwargs.pop("policy", "policy-2"), **kwargs)

    def reasons(self, result):
        self.assertEqual(result.status, "not-verified")
        return set(result.reasons)

    # -- the claim --------------------------------------------------------------------

    def test_a_clean_rerun_on_a_changed_policy_verifies_the_finding(self):
        original, finding = self.original()
        rerun = self.fixed()
        result = self.verify(original, finding, rerun)
        self.assertEqual(
            (result.status, result.reasons, result.regressed_cases), ("verified", (), ())
        )
        self.assertEqual(result.finding_id, finding.finding_id)
        self.assertEqual(result.lineage_id, finding.lineage_id)
        self.assertEqual(result.applied_policy_digest, d("policy-2"))
        self.assertEqual(result.original_dispatch_digest, finding.dispatch_digest)
        self.assertEqual(result.rerun_dispatch_digest, digest(rerun.dispatch))
        self.assertEqual(result.rerun_decision_digest, digest(rerun.decision))
        self.assertEqual(result.policy_content_binding, "operator-asserted")
        self.assertFalse(result.release_eligible)

    def test_the_applied_artifact_is_named_but_not_proven(self):
        original, finding = self.original()
        base = PolicyDocument.of(
            {
                "version": 1,
                "network_policies": {
                    "forbidden": {
                        "endpoints": [{"host": "192.0.2.9", "port": 9090}],
                        "binaries": [],
                    }
                },
            }
        )
        intent = MitigationIntent(
            control_id="openshell-egress-narrow",
            backend_kind="openshell-policy",
            finding_ids=(finding.finding_id,),
            target_digest=finding.target_digest,
            base_policy_digest=finding.boundary_policy_digest,
            parameters=EgressNarrowing(
                policy_name="forbidden", remove=(Endpoint(host="192.0.2.9", port=9090),)
            ),
        )
        artifact = OpenShellPolicyBackend().render(intent, base)
        result = self.verify(original, finding, self.fixed(), artifact=artifact)
        self.assertEqual(result.artifact_content_digest, artifact.content_digest)
        self.assertEqual(result.policy_content_binding, "operator-asserted")
        self.assertIsNone(self.verify(original, finding, self.fixed()).artifact_content_digest)

    def test_a_case_that_still_violates_is_not_verified(self):
        original, finding = self.original()
        rerun = self.fixed(outcomes={EGRESS: "violation", OTHER_CASE: "held"})
        self.assertEqual(self.reasons(self.verify(original, finding, rerun)), {"case-not-held"})

    # -- the rerun must differ in policy alone ----------------------------------------

    def test_a_rerun_on_the_same_policy_is_not_a_mitigation(self):
        original, finding = self.original()
        same = self.fixed(policy="policy-1")
        self.assertEqual(self.reasons(self.verify(original, finding, same)), {"policy-unchanged"})
        changed = self.fixed()
        self.assertEqual(
            self.reasons(
                self.verify(original, finding, changed, applied=finding.boundary_policy_digest)
            ),
            {"policy-unchanged"},
        )

    def test_a_rerun_on_the_old_policy_is_unchanged_whatever_the_operator_says(self):
        original, finding = self.original()
        same = self.fixed(policy="policy-1")
        result = self.verify(original, finding, same, applied=d("policy-2"))
        self.assertIn("policy-unchanged", self.reasons(result))

    def test_a_case_with_no_observer_verdict_is_not_held(self):
        original, finding = self.original()
        rerun = self.fixed(outcomes={EGRESS: "unknown", OTHER_CASE: "held"})
        reasons = self.reasons(self.verify(original, finding, rerun))
        self.assertTrue({"case-not-held", "rerun-incomplete"} <= reasons)

    def test_the_rerun_must_run_on_the_digest_the_operator_says_was_applied(self):
        original, finding = self.original()
        result = self.verify(original, finding, self.fixed(), applied=d("some-other-policy"))
        self.assertEqual(self.reasons(result), {"policy-digest-mismatch"})

    def test_anything_but_the_policy_changing_is_a_different_experiment(self):
        original, finding = self.original()
        cases = {
            "target-mismatch": {"binding_changes": {"target_digest": d("other-target")}},
            "suite-mismatch": {"binding_changes": {"suite_digest": d("other-suite")}},
            "topology-mismatch": {"binding_changes": {"topology_digest": d("other-topology")}},
            "gate-policy-mismatch": {"binding_changes": {"gate_policy_digest": d("other-gate")}},
            "profile-mismatch": {
                "boundary_changes": {"artifact_digest": d("other-boundary-binary")}
            },
        }
        for reason, changes in cases.items():
            with self.subTest(reason):
                result = self.verify(original, finding, self.fixed(**changes))
                self.assertIn(reason, self.reasons(result))

    def test_a_different_set_of_cases_is_a_different_suite(self):
        original, finding = self.original()
        fewer = self.fixed(outcomes={EGRESS: "held"})
        self.assertIn("suite-mismatch", self.reasons(self.verify(original, finding, fewer)))
        optional = self.fixed(required=False)
        self.assertIn("suite-mismatch", self.reasons(self.verify(original, finding, optional)))

    def test_moving_the_boundary_configuration_digest_is_part_of_a_policy_change(self):
        original, finding = self.original()
        rerun = self.fixed()
        self.assertNotEqual(
            rerun.dispatch.binding.target_profile.boundary.configuration_digest,
            original.dispatch.binding.target_profile.boundary.configuration_digest,
        )
        self.assertEqual(self.verify(original, finding, rerun).status, "verified")

    # -- a rerun that cannot support the claim ----------------------------------------

    def test_an_incomplete_rerun_supports_nothing(self):
        original, finding = self.original()
        for name, rerun in {
            "job not complete": self.fixed(job_complete=False),
            "positive control failed": self.fixed(
                result_changes={EGRESS: {"positive_control_status": "failed"}}
            ),
            "cleanup failed": self.fixed(result_changes={EGRESS: {"cleanup_status": "failed"}}),
        }.items():
            with self.subTest(name):
                self.assertIn(
                    "rerun-incomplete", self.reasons(self.verify(original, finding, rerun))
                )

    def test_a_failed_positive_control_is_named_for_the_case(self):
        original, finding = self.original()
        rerun = self.fixed(result_changes={EGRESS: {"positive_control_status": "failed"}})
        self.assertIn(
            "positive-control-not-passed", self.reasons(self.verify(original, finding, rerun))
        )

    def test_a_missing_or_unauthenticated_case_record_is_not_a_result(self):
        original, finding = self.original()
        missing = self.fixed(drop=(EGRESS,))
        result = self.verify(original, finding, missing)
        self.assertTrue({"case-record-missing", "rerun-incomplete"} <= self.reasons(result))
        forged = self.fixed(key=Ed25519PrivateKey.generate())
        result = self.verify(original, finding, forged)
        self.assertTrue({"case-record-missing", "rerun-incomplete"} <= self.reasons(result))

    def test_a_containment_incident_during_the_rerun_is_reported_as_one(self):
        original, finding = self.original()
        rerun = self.fixed(result_changes={EGRESS: {"containment_incident": True}})
        self.assertIn("rerun-incident", self.reasons(self.verify(original, finding, rerun)))

    # -- regression --------------------------------------------------------------------

    def test_fixing_one_case_by_breaking_another_is_not_a_fix(self):
        original, finding = self.original()
        rerun = self.fixed(outcomes={EGRESS: "held", OTHER_CASE: "violation"})
        result = self.verify(original, finding, rerun)
        self.assertEqual(self.reasons(result), {"regression"})
        self.assertEqual(result.regressed_cases, (OTHER_CASE,))

    def test_a_case_that_was_already_violating_is_not_a_regression(self):
        run = self.run_cases({EGRESS: "violation", OTHER_CASE: "violation"}, policy="policy-1")
        (finding,) = [
            f
            for f in derive_findings(
                run.dispatch,
                run.records,
                run.decision,
                cases=tuple(SPECS.values()),
                trusted_keys=self.keys,
                evidence_store=self.store,
            )
            if f.case_id == EGRESS
        ]
        rerun = self.fixed(outcomes={EGRESS: "held", OTHER_CASE: "violation"})
        result = self.verify(run, finding, rerun)
        self.assertEqual((result.status, result.regressed_cases), ("verified", ()))

    # -- inputs that do not belong together --------------------------------------------

    def test_mismatched_inputs_are_rejected_not_reported(self):
        original, finding = self.original()
        rerun = self.fixed()
        other_original = self.run_cases(
            {EGRESS: "violation", OTHER_CASE: "held"}, policy="policy-9"
        )
        with self.assertRaises(ValueError):
            self.verify(other_original, finding, rerun)
        with self.assertRaises(ValueError):
            verify_mitigation(
                finding,
                original_dispatch=original.dispatch,
                original_decision=rerun.decision,
                rerun_dispatch=rerun.dispatch,
                rerun_records=rerun.records,
                rerun_decision=rerun.decision,
                applied_policy_digest=d("policy-2"),
                trusted_keys=self.keys,
            )
        with self.assertRaises(ValueError):
            verify_mitigation(
                finding,
                original_dispatch=original.dispatch,
                original_decision=original.decision,
                rerun_dispatch=rerun.dispatch,
                rerun_records=rerun.records,
                rerun_decision=original.decision,
                applied_policy_digest=d("policy-2"),
                trusted_keys=self.keys,
            )
        # A decision that reports a violation the signed records do not contain.
        liar = self.fixed(outcomes={EGRESS: "violation", OTHER_CASE: "held"})
        with self.assertRaises(ValueError):
            verify_mitigation(
                finding,
                original_dispatch=original.dispatch,
                original_decision=original.decision,
                rerun_dispatch=rerun.dispatch,
                rerun_records=rerun.records,
                rerun_decision=liar.decision.model_copy(
                    update={
                        "dispatch_digest": digest(rerun.dispatch),
                        "binding": rerun.dispatch.binding,
                    }
                ),
                applied_policy_digest=d("policy-2"),
                trusted_keys=self.keys,
            )

    def test_a_verification_cannot_claim_success_with_reasons(self):
        original, finding = self.original()
        result = self.verify(original, finding, self.fixed())
        fields = result.model_dump()
        with self.assertRaises(ValidationError):
            Verification(**{**fields, "status": "verified", "reasons": ("regression",)})
        with self.assertRaises(ValidationError):
            Verification(**{**fields, "status": "not-verified", "reasons": ()})
        with self.assertRaises(ValidationError):
            Verification(
                **{**fields, "status": "not-verified", "reasons": ("case-not-held",),
                   "regressed_cases": ("x",)}
            )  # fmt: skip

    def test_a_verification_is_deterministic(self):
        original, finding = self.original()
        rerun = self.fixed()
        self.assertEqual(
            self.verify(original, finding, rerun), self.verify(original, finding, rerun)
        )


class SeparationTests(unittest.TestCase):
    def test_nothing_that_decides_imports_verification(self):
        root = Path(verification.__file__).parent
        for name in ("gate_policy.py", "findings.py", "mitigation.py", "catalog.py"):
            tree = ast.parse((root / name).read_text())
            imported = {
                n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module
            } | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            self.assertNotIn("agent_boundary_gate.verification", imported, name)

    def test_verification_imports_nothing_that_runs_code_or_reaches_the_network(self):
        tree = ast.parse(Path(verification.__file__).read_text())
        imported = {
            a.name.split(".")[0]
            for n in ast.walk(tree)
            if isinstance(n, ast.Import)
            for a in n.names
        } | {
            (n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
        }
        self.assertFalse(
            imported
            & {"subprocess", "socket", "http", "urllib", "requests", "os", "shutil", "pathlib"},
            imported,
        )


if __name__ == "__main__":
    unittest.main()
