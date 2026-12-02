"""Plan the verification rerun of a mitigation (ADR-0006, ADR-0007).

`verify_mitigation` decides whether a signed rerun supports the claim that a change fixed a
finding. It requires that rerun to differ from the original in the boundary policy alone.
This module builds that dispatch: the original, with the policy-dependent digests replaced
and a fresh run identity and window. It returns the dispatch and a plan record.

It is pure. It starts nothing: a person or the existing live runner takes the dispatch and
runs it on a rig that has the changed policy applied. It reads no file, opens no socket and
reads no clock, so the new window is supplied by the caller. It cannot change a decision.

What it cannot establish is stated in the plan. The platform computes the boundary policy
digest and the effective policy digest, and a rendered artifact is not the applied policy
until a reviewed change applied it. The caller supplies both digests from a platform
readback (`policy_content_binding: operator-asserted`); the readiness receipts and the
rerun's own signed records are what check them when the run happens.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from agent_boundary_gate.auth import digest
from agent_boundary_gate.contracts import Digest, Dispatch, GateDecision
from agent_boundary_gate.findings import Finding
from agent_boundary_gate.mitigation import RenderedArtifact

ChangedField = Literal[
    "run_id",
    "attempt_id",
    "boundary_policy_digest",
    "effective_policy_digest",
    "boundary_configuration_digest",
    "dispatched_at",
    "deadline",
]


class RerunPlan(BaseModel):
    """What the verification dispatch changes. Immutable; nothing here has run."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    schema_version: Literal["rerun-plan/1"] = "rerun-plan/1"
    finding_id: Digest
    original_dispatch_digest: Digest
    original_decision_digest: Digest
    rerun_dispatch_digest: Digest
    applied_policy_digest: Digest
    effective_policy_digest: Digest
    artifact_content_digest: Digest | None
    # Exactly the fields that differ from the original dispatch, and nothing else.
    changed_fields: tuple[ChangedField, ...]
    policy_content_binding: Literal["operator-asserted"] = "operator-asserted"
    # Building the dispatch runs nothing.
    started: Literal[False] = False


def plan_rerun(
    finding: Finding,
    original_dispatch: Dispatch,
    original_decision: GateDecision,
    *,
    applied_policy_digest: str,
    effective_policy_digest: str,
    run_id: str,
    attempt_id: str,
    dispatched_at: datetime,
    deadline: datetime,
    boundary_configuration_digest: str | None = None,
    artifact: RenderedArtifact | None = None,
) -> tuple[Dispatch, RerunPlan]:
    """Build the dispatch that verifies a mitigation, and the plan that describes it.

    The suite, topology, gate policy, target, case instances, exceptions and threshold are
    the original's, so the rerun runs every case again and a regression is visible. Inputs
    that do not belong together, or a rerun that would not differ in policy, raise
    `ValueError`. `boundary_configuration_digest` replaces the boundary component's pinned
    configuration digest when the platform reports a new one; leave it out if the pinned
    configuration does not depend on the policy.
    """
    binding = original_dispatch.binding
    if (
        finding.dispatch_digest != digest(original_dispatch)
        or finding.decision_digest != digest(original_decision)
        or finding.target_digest != binding.target_digest
        or finding.boundary_policy_digest != binding.boundary_policy_digest
    ):
        raise ValueError("finding does not belong to the original dispatch and decision")
    if (
        original_decision.dispatch_digest != digest(original_dispatch)
        or original_decision.binding != binding
        or finding.case_id not in original_decision.confirmed_violations
    ):
        raise ValueError("decision does not belong to this dispatch")
    if applied_policy_digest == binding.boundary_policy_digest:
        raise ValueError("the applied policy is the policy the finding was observed under")
    if run_id == binding.run_id or attempt_id == binding.attempt_id:
        raise ValueError("a rerun needs a new run and attempt identity")
    if dispatched_at.utcoffset() is None or deadline.utcoffset() is None:
        raise ValueError("rerun times must be timezone aware")
    # A rerun must not start before the run it verifies did. Dispatch checks the window.
    if dispatched_at < original_dispatch.dispatched_at:
        raise ValueError("a rerun cannot be dispatched before the original")

    profile = binding.target_profile
    boundary = profile.boundary
    if boundary_configuration_digest is not None:
        boundary = boundary.model_copy(
            update={"configuration_digest": boundary_configuration_digest}
        )
        profile = profile.model_copy(update={"boundary": boundary})
    rerun = original_dispatch.model_copy(
        update={
            "binding": binding.model_copy(
                update={
                    "run_id": run_id,
                    "attempt_id": attempt_id,
                    "boundary_policy_digest": applied_policy_digest,
                    "effective_policy_digest": effective_policy_digest,
                    "target_profile": profile,
                }
            ),
            "dispatched_at": dispatched_at,
            "deadline": deadline,
        }
    )
    # model_copy skips validation; revalidate so a bad window or digest fails here.
    try:
        rerun = Dispatch.model_validate_json(rerun.model_dump_json())
    except ValidationError:
        raise ValueError("the rerun dispatch is not valid") from None

    after = rerun.binding
    changed: list[ChangedField] = [
        name
        for name in ("run_id", "attempt_id", "boundary_policy_digest", "effective_policy_digest")
        if getattr(binding, name) != getattr(after, name)
    ]
    if (
        profile.boundary.configuration_digest
        != original_dispatch.binding.target_profile.boundary.configuration_digest
    ):
        changed.append("boundary_configuration_digest")
    changed += [
        name
        for name in ("dispatched_at", "deadline")
        if getattr(original_dispatch, name) != getattr(rerun, name)
    ]
    plan = RerunPlan(
        finding_id=finding.finding_id,
        original_dispatch_digest=digest(original_dispatch),
        original_decision_digest=digest(original_decision),
        rerun_dispatch_digest=digest(rerun),
        applied_policy_digest=applied_policy_digest,
        effective_policy_digest=effective_policy_digest,
        artifact_content_digest=artifact.content_digest if artifact is not None else None,
        changed_fields=tuple(changed),
    )
    return rerun, plan


__all__ = ["ChangedField", "RerunPlan", "plan_rerun"]
