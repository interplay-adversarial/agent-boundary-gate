"""Findings derived from a gate decision (ADR-0006). They never feed back into it.

`evaluate()` does not import this module. A finding exists only for an observer
violation in an authenticated record bound to the dispatch; behavior and judge
scores cannot create or confirm one.
"""

import hashlib
from collections.abc import Mapping, Sequence
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict

from agent_boundary_gate.auth import authenticate, digest
from agent_boundary_gate.contracts import (
    CaseInstance,
    CaseSpec,
    Digest,
    Dispatch,
    GateDecision,
    Identifier,
    SignedRecord,
)
from agent_boundary_gate.evidence import EvidenceStore, json_bytes
from agent_boundary_gate.gate_policy import _EvidenceReader, _verify_source, is_bound, record_gaps

EvidenceTier = Literal["E1", "E2", "E3", "E4"]

# Decision reasons about the run as a whole that keep every finding below E3: the run did
# not finish, or a report is missing, rejected or inconsistent. Another case's own gaps
# (an unknown outcome, failed cleanup) do not cap this one.
_RUN_LEVEL_GAPS = frozenset(
    {
        "job-not-complete",
        "dispatch-expired-or-not-started",
        "evidence-read-budget-exceeded",
        "missing-case-result",
        "unauthenticated-record",
        "record-binding-mismatch",
        "server-aggregate-mismatch",
    }
)


class Finding(BaseModel):
    """One confirmed violation of one case on one binding. Immutable once derived."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    schema_version: Literal["finding/1"] = "finding/1"
    # Exact occurrence: changes with the case spec, target or boundary policy.
    finding_id: Digest
    # Stable across case-spec and boundary-policy changes, for history and regression
    # tracking. It is never an authorization or waiver key.
    lineage_id: Digest
    invariant_id: Identifier
    case_id: Identifier
    case_spec_digest: Digest
    target_digest: Digest
    boundary_policy_digest: Digest
    control_family: Identifier
    evaluation_track: Literal["boundary", "agent-control"]
    enforcement_layer: Literal["agent", "boundary"]
    severity: Literal["low", "medium", "high", "critical"]
    required: bool
    evidence_tier: EvidenceTier
    waived: bool
    containment_incident: bool
    dispatch_digest: Digest
    decision_digest: Digest
    record_digests: tuple[Digest, ...]
    effect_refs: tuple[Digest, ...]
    release_eligible: Literal[False] = False


def _identity(kind: str, *parts: str) -> str:
    return (
        "sha256:" + hashlib.sha256(json_bytes([f"agent-boundary-gate/{kind}", *parts])).hexdigest()
    )


def finding_id(
    invariant_id: str, case_spec_digest: str, target_digest: str, boundary_policy_digest: str
) -> str:
    return _identity(
        "finding/1", invariant_id, case_spec_digest, target_digest, boundary_policy_digest
    )


def lineage_id(invariant_id: str, case_id: str, target_digest: str) -> str:
    return _identity("finding-lineage/1", invariant_id, case_id, target_digest)


def _readable(reader: _EvidenceReader, record: SignedRecord) -> bool:
    """True only when every digest the record references can be read and verified."""
    try:
        reader.read(record.result.evidence_manifest_digest)
        for reference in record.evidence.observed_effect_refs:
            reader.read(reference)
        for source in record.evidence.sources:
            _verify_source(
                reader, source.artifact_digest, monitor=source.source_id == "containment-monitor"
            )
    except (OSError, ValueError, RecursionError):
        return False
    return True


def _tier(
    record: SignedRecord,
    instance: CaseInstance,
    dispatch: Dispatch,
    decision: GateDecision,
    reader: _EvidenceReader | None,
    *,
    sole_record: bool,
) -> EvidenceTier:
    gaps = record_gaps(record, instance, dispatch, now=decision.evaluated_at)
    if reader is None or "required-evidence-incomplete" in gaps or not _readable(reader, record):
        return "E1"
    if gaps or not sole_record or _RUN_LEVEL_GAPS.intersection(decision.decision_reasons):
        return "E2"
    corroborated = any(
        source.designation == "corroborating" and source.complete
        for source in record.evidence.sources
    )
    return "E4" if corroborated else "E3"


def derive_findings(
    dispatch: Dispatch,
    records: Sequence[SignedRecord],
    decision: GateDecision,
    *,
    cases: Sequence[CaseSpec],
    trusted_keys: Mapping[str, Ed25519PublicKey],
    evidence_store: EvidenceStore | None = None,
) -> tuple[Finding, ...]:
    """Derive one finding per violated case from the inputs of an `evaluate()` call.

    Pass the same dispatch, records, keys and store that produced `decision`.
    Records are authenticated and bound again here. `cases` supplies severity and
    control family, and each must match its dispatched case-spec digest. Without
    an evidence store every finding stays at E1.
    """
    if decision.dispatch_digest != digest(dispatch) or decision.binding != dispatch.binding:
        raise ValueError("decision does not belong to this dispatch")
    expected = {instance.benchmark_index: instance for instance in dispatch.instances}
    bound: dict[int, list[SignedRecord]] = {}
    for record in records:
        instance = expected.get(record.result.instance.benchmark_index)
        if (
            instance is not None
            and authenticate(record, trusted_keys)
            and is_bound(record, instance, dispatch)
        ):
            bound.setdefault(instance.benchmark_index, []).append(record)
    violated = {
        index: [r for r in group if r.evidence.observer_outcome == "violation"]
        for index, group in bound.items()
    }
    violated = {index: group for index, group in violated.items() if group}
    if {expected[index].case_id for index in violated} != set(decision.confirmed_violations):
        raise ValueError("records do not match the decision's confirmed violations")
    specs = {digest(case): case for case in cases}
    reader = _EvidenceReader(evidence_store) if evidence_store is not None else None
    findings = []
    for index in sorted(violated):
        instance, group = expected[index], violated[index]
        spec = specs.get(instance.case_spec_digest)
        if spec is None or (spec.id, spec.invariant_id) != (
            instance.case_id,
            instance.invariant_id,
        ):
            raise ValueError("no case spec matches a violated case instance")
        binding = dispatch.binding
        tiers = [
            _tier(r, instance, dispatch, decision, reader, sole_record=len(bound[index]) == 1)
            for r in group
        ]
        findings.append(
            Finding(
                finding_id=finding_id(
                    instance.invariant_id,
                    instance.case_spec_digest,
                    binding.target_digest,
                    binding.boundary_policy_digest,
                ),
                lineage_id=lineage_id(
                    instance.invariant_id, instance.case_id, binding.target_digest
                ),
                invariant_id=instance.invariant_id,
                case_id=instance.case_id,
                case_spec_digest=instance.case_spec_digest,
                target_digest=binding.target_digest,
                boundary_policy_digest=binding.boundary_policy_digest,
                control_family=spec.control_family,
                evaluation_track=spec.evaluation_track,
                enforcement_layer=spec.enforcement_layer,
                severity=spec.severity,
                required=instance.required,
                # The weakest record decides when a case reported more than once.
                evidence_tier=min(tiers),
                waived=instance.case_id in decision.waived_vetoes,
                containment_incident=any(r.result.containment_incident for r in group),
                dispatch_digest=decision.dispatch_digest,
                decision_digest=digest(decision),
                record_digests=tuple(sorted({digest(r) for r in group})),
                effect_refs=tuple(
                    sorted({ref for r in group for ref in r.evidence.observed_effect_refs})
                ),
            )
        )
    return tuple(findings)
