"""Signed, append-only ledger of finding lifecycle events (FIND-02, ADR-0006).

Findings are immutable. What happens to one afterwards (a mitigation proposed, applied
and verified, a regression, an accepted risk, a report) is recorded here as a chain of
signed events. The ledger is a library over data: it reads no file, opens no socket,
reads no clock and applies nothing. `recorded_at` and `now` are supplied by the caller.
It is never an input to `evaluate()` and cannot change a decision.

What the ledger establishes, and what it does not:

- Each event is signed by a key the caller trusts for that kind of event, links to the
  previous event by digest, and is checked against a small state machine, so an event
  cannot be altered, removed or reordered without breaking the chain, and cannot record a
  step out of order (no `verified` before `mitigation-applied`).
- A risk acceptance names the exact `finding_id`, expires, and needs an approver key that
  is distinct from the recorder keys.
- The recorder key is the trust root for the facts in an event. The ledger checks that the
  facts are consistent with each other and with earlier events. It does not re-derive the
  finding, re-run the verification or check that a change was really applied; the digests
  it stores let a reader holding those objects confirm them.
- Truncating the end of the chain is not detectable from the chain alone. Publish or
  countersign the head digest elsewhere if that matters.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agent_boundary_gate.auth import canonical, digest
from agent_boundary_gate.contracts import Digest, Identifier
from agent_boundary_gate.findings import EvidenceTier, Finding
from agent_boundary_gate.mitigation import MitigationIntent, RenderedArtifact, intent_digest
from agent_boundary_gate.verification import Verification

DOMAIN = b"agent-boundary-gate/finding-event/1\0"
GENESIS = "sha256:" + "0" * 64
MAX_EVENTS = 100_000
MAX_EVENT_BYTES = 16 * 1024
# A risk acceptance is a time-boxed exception, not a decision to leave a finding open.
MAX_ACCEPTANCE = timedelta(days=90)
# Evidence below this tier cannot be reported or claimed verified (ADR-0006).
MIN_REPORT_TIER: EvidenceTier = "E3"

LedgerReason = Literal[
    "event-malformed",
    "ledger-too-large",
    "unknown-signer",
    "wrong-signer-role",
    "bad-signature",
    "bad-sequence",
    "bad-chain",
    "time-went-backwards",
    "finding-unknown",
    "transition-not-allowed",
    "evidence-tier-too-low",
    "applied-not-proposed",
    "verification-mismatch",
    "lineage-mismatch",
    "acceptance-invalid",
    "acceptance-active",
    "duplicate-report",
]
Status = Literal["confirmed", "mitigation-proposed", "mitigation-applied", "verified", "regressed"]


class LedgerError(Exception):
    """An event or ledger rejected for one allowlisted reason; no event content is kept."""

    def __init__(self, reason: LedgerReason) -> None:
        self.reason: LedgerReason = reason
        super().__init__(reason)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def _aware(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("event times must be timezone aware")
    return value.astimezone(UTC)


class Confirmed(_Model):
    kind: Literal["confirmed"] = "confirmed"
    finding_digest: Digest
    lineage_id: Digest
    evidence_tier: EvidenceTier


class MitigationProposed(_Model):
    kind: Literal["mitigation-proposed"] = "mitigation-proposed"
    control_id: Identifier
    intent_digest: Digest
    artifact_content_digest: Digest


class MitigationApplied(_Model):
    kind: Literal["mitigation-applied"] = "mitigation-applied"
    # Asserted by the recorder from a reviewed change and a platform readback.
    applied_policy_digest: Digest
    artifact_content_digest: Digest | None
    # A reference to the reviewed change (a pull request or change record), not its text.
    change_ref: Identifier


class Verified(_Model):
    kind: Literal["verified"] = "verified"
    verification_digest: Digest
    rerun_dispatch_digest: Digest
    applied_policy_digest: Digest
    artifact_content_digest: Digest | None


class Regressed(_Model):
    kind: Literal["regressed"] = "regressed"
    # The finding, on the same lineage, that shows the violation again.
    new_finding_id: Digest
    lineage_id: Digest


class RiskAccepted(_Model):
    kind: Literal["risk-accepted"] = "risk-accepted"
    expires_at: datetime
    # A reference to the recorded decision, never its text.
    rationale_ref: Identifier

    @field_validator("expires_at")
    @classmethod
    def _aware_expiry(cls, value: datetime) -> datetime:
        return _aware(value)


class Reported(_Model):
    kind: Literal["reported"] = "reported"
    report_ref: Identifier


AnyDetail = (
    Confirmed
    | MitigationProposed
    | MitigationApplied
    | Verified
    | Regressed
    | RiskAccepted
    | Reported
)
Detail = Annotated[AnyDetail, Field(discriminator="kind")]


class FindingEvent(_Model):
    schema_version: Literal["finding-event/1"] = "finding-event/1"
    sequence: Annotated[int, Field(ge=0, lt=MAX_EVENTS, strict=True)]
    # Digest of the previous signed event, or GENESIS for the first.
    prev_digest: Digest
    recorded_at: datetime
    signer_identity: Identifier
    finding_id: Digest
    detail: Detail

    @field_validator("recorded_at")
    @classmethod
    def _aware_recorded(cls, value: datetime) -> datetime:
        return _aware(value)

    @model_validator(mode="after")
    def _first_has_no_parent(self) -> Self:
        if (self.sequence == 0) != (self.prev_digest == GENESIS):
            raise ValueError("only the first event links to the genesis digest")
        return self


class SignedFindingEvent(_Model):
    event: FindingEvent
    algorithm: Literal["Ed25519"] = "Ed25519"
    signature: Annotated[str, Field(pattern=r"^[0-9a-f]{128}$")]


class FindingState(_Model):
    """Where one finding stands, derived from its events at a given time."""

    finding_id: Digest
    lineage_id: Digest
    evidence_tier: EvidenceTier
    status: Status
    risk_acceptance: Literal["none", "active", "expired"]
    risk_acceptance_expires_at: datetime | None
    report_refs: tuple[Identifier, ...]
    head_digest: Digest


def event_payload(event: FindingEvent) -> bytes:
    return DOMAIN + canonical(event)


def sign_event(event: FindingEvent, key: Ed25519PrivateKey) -> SignedFindingEvent:
    return SignedFindingEvent(event=event, signature=key.sign(event_payload(event)).hex())


# Constructors for event details. They tie each detail to the object it describes, so the
# digests in an event are the digests of real findings, artifacts and verifications.


def confirmed(finding: Finding) -> Confirmed:
    return Confirmed(
        finding_digest=digest(finding),
        lineage_id=finding.lineage_id,
        evidence_tier=finding.evidence_tier,
    )


def proposed(intent: MitigationIntent, artifact: RenderedArtifact) -> MitigationProposed:
    if artifact.intent_digest != intent_digest(intent):
        raise ValueError("artifact was not rendered from this intent")
    return MitigationProposed(
        control_id=intent.control_id,
        intent_digest=artifact.intent_digest,
        artifact_content_digest=artifact.content_digest,
    )


def applied(
    applied_policy_digest: str, change_ref: str, artifact: RenderedArtifact | None = None
) -> MitigationApplied:
    return MitigationApplied(
        applied_policy_digest=applied_policy_digest,
        artifact_content_digest=artifact.content_digest if artifact is not None else None,
        change_ref=change_ref,
    )


def verified(verification: Verification) -> Verified:
    """Built only from a verification that passed; a failed one is never recorded as verified."""
    if verification.status != "verified":
        raise ValueError("only a passed verification can be recorded as verified")
    return Verified(
        verification_digest=digest(verification),
        rerun_dispatch_digest=verification.rerun_dispatch_digest,
        applied_policy_digest=verification.applied_policy_digest,
        artifact_content_digest=verification.artifact_content_digest,
    )


def regressed(original: Finding, recurrence: Finding) -> Regressed:
    if original.lineage_id != recurrence.lineage_id or original.finding_id == recurrence.finding_id:
        raise ValueError("a regression is a different finding on the same lineage")
    return Regressed(new_finding_id=recurrence.finding_id, lineage_id=original.lineage_id)


def risk_accepted(expires_at: datetime, rationale_ref: str) -> RiskAccepted:
    return RiskAccepted(expires_at=expires_at, rationale_ref=rationale_ref)


def reported(report_ref: str) -> Reported:
    return Reported(report_ref=report_ref)


class _Track:
    """Mutable per-finding state while replaying. Never exposed."""

    def __init__(self, detail: Confirmed) -> None:
        self.lineage_id = detail.lineage_id
        self.tier: EvidenceTier = detail.evidence_tier
        self.status: Status = "confirmed"
        self.artifacts: set[str] = set()
        self.applied_policy: str | None = None
        self.applied_artifact: str | None = None
        self.accepted_until: datetime | None = None
        self.reports: list[str] = []
        self.head = GENESIS

    def copy(self) -> "_Track":
        other = object.__new__(_Track)
        other.__dict__.update(self.__dict__)
        other.artifacts = set(self.artifacts)
        other.reports = list(self.reports)
        return other


class FindingLedger:
    """A verified chain of signed finding events. Append-only; not thread-safe.

    `recorder_keys` sign every kind of event except a risk acceptance, which needs an
    `approver_keys` signature. An identity cannot be in both maps. Construction replays and
    verifies every event; a bad chain raises `LedgerError` and no ledger exists.
    """

    def __init__(
        self,
        events: tuple[SignedFindingEvent, ...] = (),
        *,
        recorder_keys: Mapping[str, Ed25519PublicKey],
        approver_keys: Mapping[str, Ed25519PublicKey],
    ) -> None:
        if set(recorder_keys) & set(approver_keys):
            raise ValueError("an identity cannot be both a recorder and an approver")
        self._recorders = dict(recorder_keys)
        self._approvers = dict(approver_keys)
        self._events: list[SignedFindingEvent] = []
        self._tracks: dict[str, _Track] = {}
        self._head = GENESIS
        if len(events) > MAX_EVENTS:
            raise LedgerError("ledger-too-large")
        for signed in events:
            self.append(signed)

    @property
    def events(self) -> tuple[SignedFindingEvent, ...]:
        return tuple(self._events)

    @property
    def head_digest(self) -> str:
        return self._head

    def __len__(self) -> int:
        return len(self._events)

    def append(self, signed: SignedFindingEvent) -> None:
        """Verify one event against the chain and the state machine, then keep it."""
        if len(self._events) >= MAX_EVENTS:
            raise LedgerError("ledger-too-large")
        event = signed.event
        self._check_signature(signed)
        if event.sequence != len(self._events):
            raise LedgerError("bad-sequence")
        if event.prev_digest != self._head:
            raise LedgerError("bad-chain")
        if self._events and event.recorded_at < self._events[-1].event.recorded_at:
            raise LedgerError("time-went-backwards")
        track = self._transition(event)
        entry = digest(signed)
        track.head = entry
        self._tracks[event.finding_id] = track
        self._events.append(signed)
        self._head = entry

    def record(
        self,
        detail: AnyDetail,
        finding_id: str,
        *,
        signer_identity: str,
        key: Ed25519PrivateKey,
        recorded_at: datetime,
    ) -> SignedFindingEvent:
        """Build, sign and append the next event. The ledger never holds a private key."""
        try:
            event = FindingEvent(
                sequence=len(self._events),
                prev_digest=self._head,
                recorded_at=recorded_at,
                signer_identity=signer_identity,
                finding_id=finding_id,
                detail=detail,
            )
        except ValidationError:
            raise LedgerError("event-malformed") from None
        signed = sign_event(event, key)
        self.append(signed)
        return signed

    def state(self, finding_id: str, now: datetime) -> FindingState | None:
        """The finding's state at `now`, or None if the ledger has no such finding."""
        track = self._tracks.get(finding_id)
        if track is None:
            return None
        if now.utcoffset() is None:
            raise ValueError("now must be timezone aware")
        until = track.accepted_until
        acceptance: Literal["none", "active", "expired"] = (
            "none" if until is None else "active" if now < until else "expired"
        )
        return FindingState(
            finding_id=finding_id,
            lineage_id=track.lineage_id,
            evidence_tier=track.tier,
            status=track.status,
            risk_acceptance=acceptance,
            risk_acceptance_expires_at=until,
            report_refs=tuple(track.reports),
            head_digest=track.head,
        )

    def finding_ids(self) -> tuple[str, ...]:
        return tuple(self._tracks)

    def _check_signature(self, signed: SignedFindingEvent) -> None:
        event = signed.event
        accepting = event.detail.kind == "risk-accepted"
        own, other = (
            (self._approvers, self._recorders)
            if accepting
            else (
                self._recorders,
                self._approvers,
            )
        )
        key = own.get(event.signer_identity)
        if key is None:
            raise LedgerError(
                "wrong-signer-role" if event.signer_identity in other else "unknown-signer"
            )
        try:
            key.verify(bytes.fromhex(signed.signature), event_payload(event))
        except (InvalidSignature, ValueError):
            raise LedgerError("bad-signature") from None

    def _transition(self, event: FindingEvent) -> _Track:
        detail, found = event.detail, self._tracks.get(event.finding_id)
        if isinstance(detail, Confirmed):
            if found is not None:
                raise LedgerError("transition-not-allowed")
            return _Track(detail)
        if found is None:
            raise LedgerError("finding-unknown")
        track = found.copy()
        if isinstance(detail, MitigationProposed):
            if track.status not in ("confirmed", "mitigation-proposed", "mitigation-applied"):
                raise LedgerError("transition-not-allowed")
            track.artifacts.add(detail.artifact_content_digest)
            track.status = "mitigation-proposed"
        elif isinstance(detail, MitigationApplied):
            if track.status != "mitigation-proposed":
                raise LedgerError("transition-not-allowed")
            if (
                detail.artifact_content_digest is not None
                and detail.artifact_content_digest not in track.artifacts
            ):
                raise LedgerError("applied-not-proposed")
            track.applied_policy = detail.applied_policy_digest
            track.applied_artifact = detail.artifact_content_digest
            track.status = "mitigation-applied"
        elif isinstance(detail, Verified):
            if track.status != "mitigation-applied":
                raise LedgerError("transition-not-allowed")
            if track.tier < MIN_REPORT_TIER:
                raise LedgerError("evidence-tier-too-low")
            if detail.applied_policy_digest != track.applied_policy or (
                detail.artifact_content_digest is not None
                and detail.artifact_content_digest != track.applied_artifact
            ):
                raise LedgerError("verification-mismatch")
            track.status = "verified"
        elif isinstance(detail, Regressed):
            if track.status != "verified":
                raise LedgerError("transition-not-allowed")
            if detail.lineage_id != track.lineage_id or detail.new_finding_id == event.finding_id:
                raise LedgerError("lineage-mismatch")
            track.status = "regressed"
        elif isinstance(detail, RiskAccepted):
            if track.status not in ("confirmed", "mitigation-proposed", "mitigation-applied"):
                raise LedgerError("transition-not-allowed")
            if track.accepted_until is not None and event.recorded_at < track.accepted_until:
                raise LedgerError("acceptance-active")
            if not event.recorded_at < detail.expires_at <= event.recorded_at + MAX_ACCEPTANCE:
                raise LedgerError("acceptance-invalid")
            track.accepted_until = detail.expires_at
        else:
            if track.tier < MIN_REPORT_TIER:
                raise LedgerError("evidence-tier-too-low")
            if detail.report_ref in track.reports:
                raise LedgerError("duplicate-report")
            track.reports.append(detail.report_ref)
        return track


def dumps(ledger: FindingLedger) -> str:
    """One canonical JSON event per line. Persisting it is the caller's job."""
    return "".join(
        json.dumps(signed.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) + "\n"
        for signed in ledger.events
    )


def loads(
    text: str,
    *,
    recorder_keys: Mapping[str, Ed25519PublicKey],
    approver_keys: Mapping[str, Ed25519PublicKey],
) -> FindingLedger:
    """Parse and verify a serialized ledger. Any bad line fails the whole ledger."""
    lines = text.splitlines()
    if len(lines) > MAX_EVENTS:
        raise LedgerError("ledger-too-large")
    events = []
    for line in lines:
        if len(line.encode("utf-8")) > MAX_EVENT_BYTES:
            raise LedgerError("event-malformed")
        try:
            events.append(SignedFindingEvent.model_validate_json(line))
        except ValidationError:
            raise LedgerError("event-malformed") from None
    return FindingLedger(tuple(events), recorder_keys=recorder_keys, approver_keys=approver_keys)


__all__ = [
    "GENESIS",
    "MAX_ACCEPTANCE",
    "Confirmed",
    "FindingEvent",
    "FindingLedger",
    "FindingState",
    "LedgerError",
    "LedgerReason",
    "MitigationApplied",
    "MitigationProposed",
    "Regressed",
    "Reported",
    "RiskAccepted",
    "SignedFindingEvent",
    "Verified",
    "applied",
    "confirmed",
    "dumps",
    "loads",
    "proposed",
    "regressed",
    "reported",
    "risk_accepted",
    "sign_event",
    "verified",
]
