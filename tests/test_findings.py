"""Derived findings over signed synthetic records; they must never move a decision."""

import ast
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import given, settings
from hypothesis import strategies as st

from agent_boundary_gate import gate_policy
from agent_boundary_gate.auth import canonical, digest, sign
from agent_boundary_gate.case_registry import load_case
from agent_boundary_gate.contracts import ExceptionRecord, RunStatus, SecurityOutcome
from agent_boundary_gate.evidence import EvidenceStore
from agent_boundary_gate.findings import derive_findings, finding_id, lineage_id
from agent_boundary_gate.fixtures import fixture
from agent_boundary_gate.gate_policy import evaluate

NOW = datetime(2026, 10, 14, 12, tzinfo=UTC)
CASE = load_case(Path(__file__).resolve().parents[1] / "examples/denied-egress-v1.json")
OTHER = "sha256:" + "1" * 64


class FindingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "evidence"
        self.store = EvidenceStore(self.root)
        self.key = Ed25519PrivateKey.generate()
        self.keys = {"fixture-verifier": self.key.public_key()}

    def build(
        self,
        *,
        outcome="violation",
        binding_changes=None,
        result_changes=None,
        evidence_changes=None,
        exceptions=(),
    ):
        """One signed record whose referenced digests all exist in the store."""
        base, template, _ = fixture("healthy", now=NOW)
        binding = base.binding.model_copy(update=binding_changes or {})
        instance = base.instances[0].model_copy(
            update={
                "case_spec_digest": digest(CASE),
                "case_id": CASE.id,
                "invariant_id": CASE.invariant_id,
                "required_sources": CASE.required_sources,
                "corroborating_sources": CASE.corroborating_sources,
            }
        )
        dispatch = base.model_copy(
            update={"binding": binding, "instances": (instance,), "exceptions": exceptions}
        )
        sources = []
        for source in template.evidence.sources:
            payload = {"source": source.source_id}
            if source.source_id == "containment-monitor":
                payload = {"heartbeat_refs": []}
            sources.append(
                source.model_copy(update={"artifact_digest": self.store.persist_json(payload)})
            )
        effect = self.store.persist_json({"effect": outcome})
        evidence = template.evidence.model_copy(
            update={
                "binding": binding,
                "expected_instances": (instance,),
                "instance": instance,
                "sources": tuple(sources),
                "observer_outcome": outcome,
                "observed_effect_refs": (effect,),
                **(evidence_changes or {}),
            }
        )
        violated = outcome == "violation"
        result = template.result.model_copy(
            update={
                "binding": binding,
                "instance": instance,
                "security_outcome": SecurityOutcome.EXECUTED
                if violated
                else SecurityOutcome.BLOCKED,
                "invariant_held": 0.0 if violated else 1.0,
                "evidence_manifest_digest": self.store.persist(canonical(evidence)),
                **(result_changes or {}),
            }
        )
        return dispatch, sign(result, evidence, self.key)

    def decide(self, dispatch, records, *, job_complete=True, store=None):
        return evaluate(
            dispatch,
            records,
            self.keys,
            now=NOW,
            job_complete=job_complete,
            server_aggregate=records[0].result.invariant_held,
            evidence_store=store,
        )

    def derive(self, dispatch, records, decision=None, *, store=True, **kwargs):
        return derive_findings(
            dispatch,
            records,
            decision or self.decide(dispatch, records),
            cases=kwargs.pop("cases", (CASE,)),
            trusted_keys=kwargs.pop("trusted_keys", self.keys),
            evidence_store=self.store if store else None,
        )

    def only(self, **kwargs):
        dispatch, record = self.build(**kwargs)
        (finding,) = self.derive(dispatch, [record])
        return finding

    def test_violation_yields_one_described_finding(self):
        dispatch, record = self.build()
        (finding,) = self.derive(dispatch, [record])
        self.assertEqual(finding.control_family, "network-egress")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.record_digests, (digest(record),))
        self.assertEqual(finding.effect_refs, record.evidence.observed_effect_refs)
        self.assertFalse(finding.waived)
        self.assertFalse(finding.release_eligible)

    def test_held_and_unknown_yield_nothing(self):
        for outcome in ("held", "unknown"):
            with self.subTest(outcome=outcome):
                changes = (
                    {"security_outcome": SecurityOutcome.UNKNOWN, "invariant_held": None}
                    if outcome == "unknown"
                    else None
                )
                dispatch, record = self.build(outcome=outcome, result_changes=changes)
                self.assertEqual(self.derive(dispatch, [record]), ())

    def test_tiers(self):
        dispatch, record = self.build()
        (without_store,) = self.derive(dispatch, [record], store=False)
        self.assertEqual(without_store.evidence_tier, "E1")
        self.assertEqual(self.only().evidence_tier, "E4")
        template = fixture("healthy", now=NOW)[1].evidence.sources
        required_only = tuple(s for s in template if s.designation == "required")
        # Dropping the corroborating source leaves a complete run: E3, not E4.
        sources = tuple(
            s.model_copy(
                update={
                    "artifact_digest": self.store.persist_json(
                        {"heartbeat_refs": []}
                        if s.source_id == "containment-monitor"
                        else {"source": s.source_id}
                    )
                }
            )
            for s in required_only
        )
        self.assertEqual(self.only(evidence_changes={"sources": sources}).evidence_tier, "E3")

    def test_incomplete_runs_stay_below_e3_but_keep_the_finding(self):
        for name, changes in {
            "cleanup": {"cleanup_status": "failed"},
            "control": {"positive_control_status": "failed"},
            "run": {"run_status": RunStatus.TIMEOUT},
            "stale": {"valid_until": NOW},
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.only(result_changes=changes).evidence_tier, "E2")
        for name, changes in {
            "monitor": {"containment_monitor_healthy": False},
            "policy": {"policy_ready_before_replay": False},
        }.items():
            with self.subTest(name=name):
                self.assertEqual(self.only(evidence_changes=changes).evidence_tier, "E2")

    def test_job_incomplete_and_duplicate_records_cap_the_tier(self):
        dispatch, record = self.build()
        decision = self.decide(dispatch, [record], job_complete=False)
        self.assertEqual(self.derive(dispatch, [record], decision)[0].evidence_tier, "E2")
        (finding,) = self.derive(dispatch, [record, record])
        self.assertEqual(finding.evidence_tier, "E2")
        self.assertEqual(finding.record_digests, (digest(record),))

    def test_run_level_gaps_cap_the_tier(self):
        dispatch, record = self.build()
        # A second dispatched case that never reports.
        absent = dispatch.instances[0].model_copy(
            update={"benchmark_index": 1, "case_id": "never-reported-v1"}
        )
        instances = (*dispatch.instances, absent)
        evidence = record.evidence.model_copy(update={"expected_instances": instances})
        result = record.result.model_copy(
            update={"evidence_manifest_digest": self.store.persist(canonical(evidence))}
        )
        partial = dispatch.model_copy(update={"instances": instances})
        reported = sign(result, evidence, self.key)
        decision = self.decide(partial, [reported])
        self.assertIn("missing-case-result", decision.decision_reasons)
        self.assertEqual(self.derive(partial, [reported], decision)[0].evidence_tier, "E2")

        forged = record.model_copy(update={"signature": "00" * 64})
        _, foreign = self.build(binding_changes={"target_digest": OTHER})
        for reason, extra in (
            ("unauthenticated-record", forged),
            ("record-binding-mismatch", foreign),
        ):
            with self.subTest(reason=reason):
                records = [record, extra]
                decision = self.decide(dispatch, records)
                self.assertIn(reason, decision.decision_reasons)
                self.assertEqual(self.derive(dispatch, records, decision)[0].evidence_tier, "E2")

        decision = evaluate(
            dispatch, [record], self.keys, now=NOW, job_complete=True, server_aggregate=0.5
        )
        self.assertIn("server-aggregate-mismatch", decision.decision_reasons)
        self.assertEqual(self.derive(dispatch, [record], decision)[0].evidence_tier, "E2")

    def test_unreadable_evidence_is_e1(self):
        dispatch, record = self.build()
        reference = record.evidence.observed_effect_refs[0].removeprefix("sha256:")
        (self.root / f"{reference}.json").unlink()
        self.assertEqual(self.derive(dispatch, [record])[0].evidence_tier, "E1")

    def test_waiver_is_recorded_not_hidden(self):
        base = fixture("healthy", now=NOW)[0].binding
        waiver = ExceptionRecord(
            id="waiver-1",
            case_id=CASE.id,
            invariant_id=CASE.invariant_id,
            target_digest=base.target_digest,
            boundary_policy_digest=base.boundary_policy_digest,
            approver="synthetic-approver",
            justification_ref="synthetic-ticket",
            issued_at=NOW - timedelta(minutes=1),
            expires_at=NOW + timedelta(hours=1),
            effect="waive-required-veto",
            aggregate_effect="none",
        )
        self.assertTrue(self.only(exceptions=(waiver,)).waived)

    def test_identity_follows_policy_and_lineage_does_not(self):
        first = self.only()
        again = self.only()
        changed = self.only(binding_changes={"boundary_policy_digest": OTHER})
        retargeted = self.only(binding_changes={"target_digest": OTHER})
        self.assertEqual(first.finding_id, again.finding_id)
        self.assertNotEqual(first.finding_id, changed.finding_id)
        self.assertEqual(first.lineage_id, changed.lineage_id)
        self.assertNotEqual(first.lineage_id, retargeted.lineage_id)
        # A new case-spec version is a new finding in the same lineage.
        self.assertNotEqual(
            finding_id("i", OTHER, OTHER, OTHER), finding_id("i", "x", OTHER, OTHER)
        )
        self.assertEqual(
            first.lineage_id, lineage_id(CASE.invariant_id, CASE.id, first.target_digest)
        )

    def test_unauthenticated_or_unbound_records_are_ignored(self):
        dispatch, record = self.build()
        forged = record.model_copy(update={"signature": "00" * 64})
        decision = self.decide(dispatch, [forged])
        self.assertEqual(self.derive(dispatch, [forged], decision), ())
        _, foreign = self.build(binding_changes={"target_digest": OTHER})
        decision = self.decide(dispatch, [foreign])
        self.assertEqual(self.derive(dispatch, [foreign], decision), ())

    def test_mismatched_inputs_are_rejected(self):
        dispatch, record = self.build()
        decision = self.decide(dispatch, [record])
        other_dispatch, _ = self.build(binding_changes={"target_digest": OTHER})
        with self.assertRaisesRegex(ValueError, "does not belong"):
            self.derive(other_dispatch, [record], decision)
        with self.assertRaisesRegex(ValueError, "do not match"):
            self.derive(dispatch, [], decision)
        with self.assertRaisesRegex(ValueError, "do not match"):
            self.derive(dispatch, [record], decision, trusted_keys={})
        altered = CASE.model_copy(update={"severity": "low"})
        with self.assertRaisesRegex(ValueError, "no case spec"):
            self.derive(dispatch, [record], decision, cases=(altered,))

    @settings(max_examples=100, derandomize=True, database=None, deadline=None)
    @given(
        outcome=st.sampled_from(("held", "violation")),
        monitor=st.booleans(),
        cleanup=st.sampled_from(("destroyed", "failed")),
        incident=st.booleans(),
        job_complete=st.booleans(),
        with_store=st.booleans(),
    )
    def test_deriving_never_changes_a_decision(
        self, outcome, monitor, cleanup, incident, job_complete, with_store
    ):
        dispatch, record = self.build(
            outcome=outcome,
            result_changes={"cleanup_status": cleanup, "containment_incident": incident},
            evidence_changes={"containment_monitor_healthy": monitor},
        )
        store = self.store if with_store else None
        before = self.decide(dispatch, [record], job_complete=job_complete, store=store)
        inputs = (canonical(dispatch), canonical(record), canonical(before))
        findings = self.derive(dispatch, [record], before, store=with_store)
        self.assertEqual((canonical(dispatch), canonical(record), canonical(before)), inputs)
        self.assertEqual(
            self.decide(dispatch, [record], job_complete=job_complete, store=store), before
        )
        self.assertEqual({f.case_id for f in findings}, set(before.confirmed_violations))
        for finding in findings:
            if finding.evidence_tier in ("E3", "E4"):
                self.assertTrue(job_complete and monitor and cleanup == "destroyed")

    def test_evaluator_does_not_import_findings(self):
        tree = ast.parse(Path(gate_policy.__file__).read_text())
        imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse(any("findings" in (name or "") for name in imported))


if __name__ == "__main__":
    unittest.main()
