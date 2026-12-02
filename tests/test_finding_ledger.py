"""The finding ledger is tamper-evident, role-separated and ordered by a state machine."""

import ast
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_catalog import finding
from test_mitigation import BACKEND, BASE, narrowing

from agent_boundary_gate import finding_ledger as fl
from agent_boundary_gate.finding_ledger import FindingLedger, LedgerError
from agent_boundary_gate.mitigation import PolicyDocument
from agent_boundary_gate.verification import Verification


def sha(char: str) -> str:
    return "sha256:" + char * 64


T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
RECORDER, APPROVER = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
KEYS = {
    "recorder_keys": {"rec-1": RECORDER.public_key()},
    "approver_keys": {"app-1": APPROVER.public_key()},
}
F1 = finding(finding_id=sha("a"), lineage_id=sha("b"))
F2 = finding(finding_id=sha("c"), lineage_id=sha("b"))
WEAK = finding(finding_id=sha("d"), lineage_id=sha("e"), evidence_tier="E2")

BASE_DOC = PolicyDocument.of(BASE)
INTENT = narrowing(("192.0.2.9", 9090))
ARTIFACT = BACKEND.render(INTENT, BASE_DOC)
APPLIED_DIGEST = sha("9")


def verification(**changes):
    values = {
        "finding_id": F1.finding_id,
        "lineage_id": F1.lineage_id,
        "case_id": F1.case_id,
        "applied_policy_digest": APPLIED_DIGEST,
        "artifact_content_digest": ARTIFACT.content_digest,
        "original_dispatch_digest": sha("1"),
        "rerun_dispatch_digest": sha("2"),
        "rerun_decision_digest": sha("3"),
        "status": "verified",
        "reasons": (),
        "regressed_cases": (),
    }
    return Verification(**{**values, **changes})


def ledger():
    return FindingLedger(**KEYS)


class Clock:
    def __init__(self):
        self.now = T0

    def tick(self, **delta):
        self.now += timedelta(**delta)
        return self.now


def rec(book, detail, subject=F1, *, clock=None, signer="rec-1", key=RECORDER, at=None):
    return book.record(
        detail,
        subject.finding_id,
        signer_identity=signer,
        key=key,
        recorded_at=at or (clock.tick(minutes=1) if clock else T0),
    )


def through_applied(book, clock, subject=F1):
    rec(book, fl.confirmed(subject), subject, clock=clock)
    rec(book, fl.proposed(INTENT, ARTIFACT), subject, clock=clock)
    rec(book, fl.applied(APPLIED_DIGEST, "change-42", ARTIFACT), subject, clock=clock)


def reason(call, *args, **kw):
    with unittest.TestCase().assertRaises(LedgerError) as caught:
        call(*args, **kw)
    return caught.exception.reason


class LifecycleTests(unittest.TestCase):
    def test_a_finding_goes_from_confirmed_to_verified_to_regressed(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        self.assertEqual(book.state(F1.finding_id, clock.now).status, "mitigation-applied")
        rec(book, fl.verified(verification()), clock=clock)
        state = book.state(F1.finding_id, clock.now)
        self.assertEqual(
            (state.status, state.lineage_id, state.evidence_tier), ("verified", F1.lineage_id, "E3")
        )
        rec(book, fl.regressed(F1, F2), clock=clock)
        self.assertEqual(book.state(F1.finding_id, clock.now).status, "regressed")
        self.assertEqual(len(book), 5)
        self.assertEqual(book.state(F1.finding_id, clock.now).head_digest, book.head_digest)

    def test_an_unknown_finding_has_no_state(self):
        self.assertIsNone(ledger().state(sha("f"), T0))

    def test_a_failed_verification_cannot_be_recorded_as_verified(self):
        failed = verification(status="not-verified", reasons=("case-not-held",))
        with self.assertRaises(ValueError):
            fl.verified(failed)

    def test_a_proposal_must_come_from_the_artifacts_intent(self):
        other = narrowing(("192.0.2.9", 9090), policy="allowed")
        with self.assertRaises(ValueError):
            fl.proposed(other, ARTIFACT)

    def test_a_regression_is_a_different_finding_on_the_same_lineage(self):
        with self.assertRaises(ValueError):
            fl.regressed(F1, F1)
        with self.assertRaises(ValueError):
            fl.regressed(F1, WEAK)


class OrderTests(unittest.TestCase):
    def test_each_step_needs_its_predecessor(self):
        clock = Clock()
        for first, second, expected in (
            (fl.confirmed(F1), fl.applied(APPLIED_DIGEST, "c", None), "transition-not-allowed"),
            (fl.confirmed(F1), fl.verified(verification()), "transition-not-allowed"),
            (fl.confirmed(F1), fl.regressed(F1, F2), "transition-not-allowed"),
            (fl.confirmed(F1), fl.confirmed(F1), "transition-not-allowed"),
        ):
            with self.subTest(second=second.kind):
                book = ledger()
                rec(book, first, clock=clock)
                self.assertEqual(reason(rec, book, second, clock=clock), expected)

    def test_an_event_for_an_unknown_finding_is_refused(self):
        self.assertEqual(reason(rec, ledger(), fl.reported("r-1")), "finding-unknown")

    def test_a_change_must_match_a_proposed_artifact(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        rec(book, fl.proposed(INTENT, ARTIFACT), clock=clock)
        stray = fl.MitigationApplied(
            applied_policy_digest=APPLIED_DIGEST, artifact_content_digest=sha("7"), change_ref="c"
        )
        self.assertEqual(reason(rec, book, stray, clock=clock), "applied-not-proposed")
        # A change made by hand, with no artifact named, is allowed after a proposal.
        rec(book, fl.applied(APPLIED_DIGEST, "change-by-hand", None), clock=clock)

    def test_a_verification_must_describe_the_applied_change(self):
        for changes in (
            {"applied_policy_digest": sha("8")},
            {"artifact_content_digest": sha("8")},
        ):
            with self.subTest(changes=changes):
                book, clock = ledger(), Clock()
                through_applied(book, clock)
                self.assertEqual(
                    reason(rec, book, fl.verified(verification(**changes)), clock=clock),
                    "verification-mismatch",
                )

    def test_a_regression_must_stay_on_the_lineage(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        rec(book, fl.verified(verification()), clock=clock)
        elsewhere = fl.Regressed(new_finding_id=sha("5"), lineage_id=sha("6"))
        self.assertEqual(reason(rec, book, elsewhere, clock=clock), "lineage-mismatch")
        itself = fl.Regressed(new_finding_id=F1.finding_id, lineage_id=F1.lineage_id)
        self.assertEqual(reason(rec, book, itself, clock=clock), "lineage-mismatch")

    def test_weak_evidence_cannot_be_verified_or_reported(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock, WEAK)
        self.assertEqual(
            reason(
                rec,
                book,
                fl.verified(verification(finding_id=WEAK.finding_id)),
                WEAK,
                clock=clock,
            ),
            "evidence-tier-too-low",
        )
        self.assertEqual(
            reason(rec, book, fl.reported("r-1"), WEAK, clock=clock), "evidence-tier-too-low"
        )

    def test_a_report_is_allowed_once_per_reference(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        rec(book, fl.reported("advisory-1"), clock=clock)
        rec(book, fl.reported("advisory-2"), clock=clock)
        self.assertEqual(
            reason(rec, book, fl.reported("advisory-1"), clock=clock), "duplicate-report"
        )
        self.assertEqual(
            book.state(F1.finding_id, clock.now).report_refs, ("advisory-1", "advisory-2")
        )

    def test_a_rejected_event_leaves_the_ledger_unchanged(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        before = (len(book), book.head_digest, book.state(F1.finding_id, clock.now))
        self.assertEqual(
            reason(rec, book, fl.verified(verification()), clock=clock), "transition-not-allowed"
        )
        self.assertEqual(
            (len(book), book.head_digest, book.state(F1.finding_id, clock.now)), before
        )
        rec(book, fl.proposed(INTENT, ARTIFACT), clock=clock)
        self.assertEqual(len(book), 2)


class RiskAcceptanceTests(unittest.TestCase):
    def accept(self, book, clock, days=30, subject=F1):
        expires = clock.now + timedelta(days=days)
        return rec(
            book,
            fl.risk_accepted(expires, "decision-7"),
            subject,
            clock=clock,
            signer="app-1",
            key=APPROVER,
        )

    def test_an_acceptance_is_active_then_expires(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        self.assertEqual(book.state(F1.finding_id, clock.now).risk_acceptance, "none")
        self.accept(book, clock, days=30)
        state = book.state(F1.finding_id, clock.now)
        self.assertEqual(state.risk_acceptance, "active")
        later = state.risk_acceptance_expires_at - timedelta(minutes=1)
        self.assertEqual(book.state(F1.finding_id, later).risk_acceptance, "active")
        after = state.risk_acceptance_expires_at
        self.assertEqual(book.state(F1.finding_id, after).risk_acceptance, "expired")
        after = after + timedelta(days=1)
        self.assertEqual(book.state(F1.finding_id, after).risk_acceptance, "expired")
        self.assertEqual(state.status, "confirmed")

    def test_it_binds_to_one_finding_only(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        rec(book, fl.confirmed(F2), F2, clock=clock)
        self.accept(book, clock)
        self.assertEqual(book.state(F2.finding_id, clock.now).risk_acceptance, "none")

    def test_the_expiry_must_be_in_the_future_and_bounded(self):
        for days in (-1, 0, 91, 3650):
            with self.subTest(days=days):
                book, clock = ledger(), Clock()
                rec(book, fl.confirmed(F1), clock=clock)
                self.assertEqual(reason(self.accept, book, clock, days=days), "acceptance-invalid")
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        self.accept(book, clock, days=90)

    def test_an_active_acceptance_cannot_be_stacked_but_can_be_renewed_after_expiry(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        self.accept(book, clock, days=10)
        self.assertEqual(reason(self.accept, book, clock), "acceptance-active")
        clock.tick(days=11)
        self.accept(book, clock, days=10)
        self.assertEqual(book.state(F1.finding_id, clock.now).risk_acceptance, "active")

    def test_a_verified_or_regressed_finding_needs_no_acceptance(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        rec(book, fl.verified(verification()), clock=clock)
        self.assertEqual(reason(self.accept, book, clock), "transition-not-allowed")

    def test_an_acceptance_needs_an_approver_and_only_an_approver_signs_it(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        by_recorder = fl.risk_accepted(clock.now + timedelta(days=5), "decision-7")
        self.assertEqual(reason(rec, book, by_recorder, clock=clock), "wrong-signer-role")
        self.assertEqual(
            reason(rec, book, fl.reported("r"), clock=clock, signer="app-1", key=APPROVER),
            "wrong-signer-role",
        )


class SignatureTests(unittest.TestCase):
    def test_unknown_and_mismatched_signers_are_refused(self):
        book, clock = ledger(), Clock()
        self.assertEqual(
            reason(rec, book, fl.confirmed(F1), clock=clock, signer="ghost"), "unknown-signer"
        )
        other = Ed25519PrivateKey.generate()
        self.assertEqual(
            reason(rec, book, fl.confirmed(F1), clock=clock, key=other), "bad-signature"
        )

    def test_an_identity_cannot_hold_both_roles(self):
        with self.assertRaises(ValueError):
            FindingLedger(
                recorder_keys={"same": RECORDER.public_key()},
                approver_keys={"same": APPROVER.public_key()},
            )

    def test_a_naive_time_is_malformed(self):
        book = ledger()
        self.assertEqual(
            reason(rec, book, fl.confirmed(F1), at=datetime(2026, 12, 1)), "event-malformed"
        )


class ChainTests(unittest.TestCase):
    def built(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        rec(book, fl.verified(verification()), clock=clock)
        return book

    def replay(self, events):
        return FindingLedger(tuple(events), **KEYS)

    def test_an_intact_chain_replays_to_the_same_head(self):
        book = self.built()
        again = self.replay(book.events)
        self.assertEqual((again.head_digest, len(again)), (book.head_digest, len(book)))

    def test_editing_an_event_breaks_its_signature(self):
        events = list(self.built().events)
        forged = events[1].event.model_copy(update={"finding_id": sha("5")})
        events[1] = events[1].model_copy(update={"event": forged})
        self.assertEqual(reason(self.replay, events), "bad-signature")

    def test_removing_reordering_or_repeating_an_event_is_refused(self):
        events = list(self.built().events)
        for name, changed in (
            ("remove-middle", events[:2] + events[3:]),
            ("swap", [events[0], events[2], events[1], *events[3:]]),
            ("repeat", [*events[:2], events[1], *events[2:]]),
            ("drop-first", events[1:]),
        ):
            with self.subTest(name), self.assertRaises(LedgerError):
                self.replay(changed)

    def test_an_event_linked_to_the_wrong_parent_is_refused(self):
        events = list(self.built().events)
        relinked = events[1].event.model_copy(update={"prev_digest": sha("5")})
        events[1] = fl.sign_event(relinked, RECORDER)
        self.assertEqual(reason(self.replay, events), "bad-chain")

    def test_a_wrong_sequence_number_is_refused_even_with_the_right_parent(self):
        events = list(self.built().events)
        skipped = events[1].event.model_copy(update={"sequence": 5})
        events[1] = fl.sign_event(skipped, RECORDER)
        self.assertEqual(reason(self.replay, events[:2]), "bad-sequence")

    def test_a_full_ledger_takes_no_more_events(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        original = fl.MAX_EVENTS
        try:
            fl.MAX_EVENTS = 1
            self.assertEqual(
                reason(rec, book, fl.proposed(INTENT, ARTIFACT), clock=clock), "ledger-too-large"
            )
        finally:
            fl.MAX_EVENTS = original
        self.assertEqual(len(book), 1)

    def test_time_cannot_run_backwards(self):
        book, clock = ledger(), Clock()
        rec(book, fl.confirmed(F1), clock=clock)
        self.assertEqual(
            reason(rec, book, fl.proposed(INTENT, ARTIFACT), at=T0 - timedelta(days=1)),
            "time-went-backwards",
        )

    def test_only_the_first_event_links_to_genesis(self):
        with self.assertRaises(ValueError):
            fl.FindingEvent(
                sequence=1,
                prev_digest=fl.GENESIS,
                recorded_at=T0,
                signer_identity="rec-1",
                finding_id=F1.finding_id,
                detail=fl.confirmed(F1),
            )

    def test_a_ledger_over_the_cap_is_refused(self):
        events = self.built().events
        original = fl.MAX_EVENTS
        try:
            fl.MAX_EVENTS = 2
            self.assertEqual(reason(self.replay, events), "ledger-too-large")
        finally:
            fl.MAX_EVENTS = original


class SerializationTests(unittest.TestCase):
    def test_round_trip_verifies_the_chain(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        text = fl.dumps(book)
        self.assertEqual(len(text.splitlines()), 3)
        again = fl.loads(text, **KEYS)
        self.assertEqual(again.head_digest, book.head_digest)

    def test_a_tampered_or_malformed_line_fails_the_whole_ledger(self):
        book, clock = ledger(), Clock()
        through_applied(book, clock)
        lines = fl.dumps(book).splitlines()
        tampered = lines[1].replace(F1.finding_id, sha("5"))
        for name, text in (
            ("tampered", "\n".join([lines[0], tampered, lines[2]])),
            ("garbage", "\n".join([lines[0], "not json", lines[2]])),
            ("oversize", lines[0] + "\n" + "x" * (fl.MAX_EVENT_BYTES + 1)),
            ("extra-field", lines[0].replace('"algorithm"', '"extra":1,"algorithm"')),
        ):
            with self.subTest(name), self.assertRaises(LedgerError):
                fl.loads(text, **KEYS)


class PurityTests(unittest.TestCase):
    def test_no_io_and_nothing_that_decides_imports_it(self):
        path = Path(fl.__file__)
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
            self.assertNotIn("finding_ledger", path.with_name(decider).read_text(), decider)


if __name__ == "__main__":
    unittest.main()
