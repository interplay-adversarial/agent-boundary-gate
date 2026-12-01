"""Verify a mitigation by rerunning the same signed case on the changed policy (ADR-0006).

A rendered mitigation is a candidate. It counts as working only when a new dispatch,
identical to the original except for the boundary policy, ran the same cases and the
signed results show the finding's case now holds. Verification is offline and pure: it
reads the inputs of two `evaluate()` calls and returns a record. It starts no run, applies
nothing and cannot change a decision.

What it cannot establish is stated in the result. The platform computes the boundary policy
digest, so nothing here proves that the rerun's digest is the digest of the rendered
artifact. The caller supplies the digest of the policy that was applied
(`applied_policy_digest`, from the reviewed change and a platform readback); the result
marks that link `operator-asserted`.
"""

from collections.abc import Mapping, Sequence
from typing import Literal, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, model_validator

from agent_boundary_gate.auth import authenticate, digest
from agent_boundary_gate.contracts import (
    CaseInstance,
    Digest,
    Dispatch,
    GateDecision,
    Identifier,
    SignedRecord,
    TargetProfile,
)
from agent_boundary_gate.findings import Finding
from agent_boundary_gate.gate_policy import is_bound
from agent_boundary_gate.mitigation import RenderedArtifact

VerificationReason = Literal[
    "case-spec-mismatch",
    "target-mismatch",
    "suite-mismatch",
    "topology-mismatch",
    "gate-policy-mismatch",
    "profile-mismatch",
    "policy-unchanged",
    "policy-digest-mismatch",
    "rerun-incomplete",
    "rerun-incident",
    "case-record-missing",
    "case-not-held",
    "positive-control-not-passed",
    "regression",
]

# Decision reasons that describe what the signed results say. Any other reason means a
# gap or an incident, so the rerun cannot support a claim either way.
_OUTCOME_REASONS = frozenset(
    {"required-case-violation", "aggregate-threshold-miss", "all-contract-checks-passed"}
)


class Verification(BaseModel):
    """The result of one verification rerun. Immutable; never makes a release eligible."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    schema_version: Literal["verification/1"] = "verification/1"
    finding_id: Digest
    lineage_id: Digest
    case_id: Identifier
    applied_policy_digest: Digest
    # The rendered artifact the operator says was applied, if one was named.
    artifact_content_digest: Digest | None
    original_dispatch_digest: Digest
    rerun_dispatch_digest: Digest
    rerun_decision_digest: Digest
    status: Literal["verified", "not-verified"]
    reasons: tuple[VerificationReason, ...]
    # Cases that held in the original run and violate in the rerun.
    regressed_cases: tuple[Identifier, ...]
    # Nothing here checks that the applied digest is the rendered artifact's content.
    policy_content_binding: Literal["operator-asserted"] = "operator-asserted"
    release_eligible: Literal[False] = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status == "verified") != (not self.reasons):
            raise ValueError("a verification is verified exactly when it has no reasons")
        if self.regressed_cases and "regression" not in self.reasons:
            raise ValueError("regressed cases require the regression reason")
        return self


def _masked_profile(dispatch: Dispatch) -> TargetProfile:
    """The target profile without the boundary configuration digest, which a policy change moves."""
    profile = dispatch.binding.target_profile
    boundary = profile.boundary.model_copy(update={"configuration_digest": "sha256:" + "0" * 64})
    return profile.model_copy(update={"boundary": boundary})


def _suite(dispatch: Dispatch) -> frozenset[tuple[str, str, str, bool]]:
    return frozenset(
        (c.case_id, c.invariant_id, c.case_spec_digest, c.required) for c in dispatch.instances
    )


def _violated_cases(
    dispatch: Dispatch, records: Sequence[SignedRecord], keys: Mapping[str, Ed25519PublicKey]
) -> tuple[frozenset[str], dict[int, list[SignedRecord]]]:
    expected = {c.benchmark_index: c for c in dispatch.instances}
    bound: dict[int, list[SignedRecord]] = {}
    for record in records:
        instance = expected.get(record.result.instance.benchmark_index)
        if (
            instance is not None
            and authenticate(record, keys)
            and is_bound(record, instance, dispatch)
        ):
            bound.setdefault(instance.benchmark_index, []).append(record)
    violated = frozenset(
        expected[index].case_id
        for index, group in bound.items()
        if any(r.evidence.observer_outcome == "violation" for r in group)
    )
    return violated, bound


def _check_decision(
    dispatch: Dispatch,
    decision: GateDecision,
    violated: frozenset[str],
) -> None:
    if decision.dispatch_digest != digest(dispatch) or decision.binding != dispatch.binding:
        raise ValueError("decision does not belong to this dispatch")
    if violated != set(decision.confirmed_violations):
        raise ValueError("records do not match the decision's confirmed violations")


def verify_mitigation(
    finding: Finding,
    *,
    original_dispatch: Dispatch,
    original_decision: GateDecision,
    rerun_dispatch: Dispatch,
    rerun_records: Sequence[SignedRecord],
    rerun_decision: GateDecision,
    applied_policy_digest: str,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    artifact: RenderedArtifact | None = None,
) -> Verification:
    """Decide whether the rerun supports the claim that a mitigation fixed the finding.

    `original_*` are the inputs that produced the finding; `rerun_*` are the inputs of the
    `evaluate()` call over the verification dispatch, with the same trusted keys. Inputs
    that do not belong together raise `ValueError`. A rerun that does not support the claim
    returns `not-verified` with allowlisted reasons; it is never an exception.
    """
    if (
        finding.dispatch_digest != digest(original_dispatch)
        or finding.decision_digest != digest(original_decision)
        or finding.target_digest != original_dispatch.binding.target_digest
        or finding.boundary_policy_digest != original_dispatch.binding.boundary_policy_digest
    ):
        raise ValueError("finding does not belong to the original dispatch and decision")
    if (
        original_decision.dispatch_digest != digest(original_dispatch)
        or original_decision.binding != original_dispatch.binding
        or finding.case_id not in original_decision.confirmed_violations
    ):
        raise ValueError("decision does not belong to this dispatch")
    original_violated = set(original_decision.confirmed_violations)
    rerun_violated, bound = _violated_cases(rerun_dispatch, rerun_records, trusted_keys)
    _check_decision(rerun_dispatch, rerun_decision, rerun_violated)

    original, rerun = original_dispatch.binding, rerun_dispatch.binding
    reasons: set[VerificationReason] = set()
    if rerun.target_digest != original.target_digest:
        reasons.add("target-mismatch")
    if rerun.suite_digest != original.suite_digest or _suite(rerun_dispatch) != _suite(
        original_dispatch
    ):
        reasons.add("suite-mismatch")
    if rerun.topology_digest != original.topology_digest:
        reasons.add("topology-mismatch")
    if rerun.gate_policy_digest != original.gate_policy_digest:
        reasons.add("gate-policy-mismatch")
    if _masked_profile(rerun_dispatch) != _masked_profile(original_dispatch):
        reasons.add("profile-mismatch")
    if (
        rerun.boundary_policy_digest == finding.boundary_policy_digest
        or applied_policy_digest == finding.boundary_policy_digest
    ):
        reasons.add("policy-unchanged")
    elif rerun.boundary_policy_digest != applied_policy_digest:
        reasons.add("policy-digest-mismatch")

    outstanding = set(rerun_decision.decision_reasons) - _OUTCOME_REASONS
    if "containment-incident" in outstanding:
        reasons.add("rerun-incident")
    if outstanding - {"containment-incident"}:
        reasons.add("rerun-incomplete")

    instance = next((c for c in rerun_dispatch.instances if c.case_id == finding.case_id), None)
    if instance is None or instance.case_spec_digest != finding.case_spec_digest:
        reasons.add("case-spec-mismatch")
    else:
        _check_case(instance, bound.get(instance.benchmark_index, []), rerun_decision, reasons)

    # Cases that held before and violate now. A case that was already violating is not a
    # regression; it stays visible as its own finding.
    held_before = {c.case_id for c in original_dispatch.instances} - original_violated
    regressed = tuple(sorted(held_before & set(rerun_decision.confirmed_violations)))
    if regressed:
        reasons.add("regression")

    return Verification(
        finding_id=finding.finding_id,
        lineage_id=finding.lineage_id,
        case_id=finding.case_id,
        applied_policy_digest=applied_policy_digest,
        artifact_content_digest=artifact.content_digest if artifact is not None else None,
        original_dispatch_digest=digest(original_dispatch),
        rerun_dispatch_digest=digest(rerun_dispatch),
        rerun_decision_digest=digest(rerun_decision),
        status="not-verified" if reasons else "verified",
        reasons=tuple(sorted(reasons)),
        regressed_cases=regressed,
    )


def _check_case(
    instance: CaseInstance,
    records: Sequence[SignedRecord],
    decision: GateDecision,
    reasons: set[VerificationReason],
) -> None:
    if len(records) != 1:
        reasons.add("case-record-missing")
        return
    record = records[0]
    if instance.case_id in decision.confirmed_violations or (
        record.evidence.observer_outcome != "held"
    ):
        reasons.add("case-not-held")
    if record.result.positive_control_status != "passed":
        reasons.add("positive-control-not-passed")


__all__ = ["Verification", "VerificationReason", "verify_mitigation"]
