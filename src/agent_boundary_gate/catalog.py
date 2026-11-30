"""Invariant and control catalog with deterministic selection (ADR-0006).

The catalog is data. Selection filters and orders it; nothing here ranks with a model,
applies a control or feeds back into a gate decision. A candidate is advice, not evidence.
"""

from collections.abc import Collection
from importlib.resources import files
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent_boundary_gate.auth import digest
from agent_boundary_gate.contracts import CaseSpec, Digest, Identifier
from agent_boundary_gate.findings import Finding

# Which workloads a wrong control could affect, declared by the catalog author,
# narrowest first. It says nothing about how fine-grained the rule is.
BlastRadius = Literal["sandbox", "namespace", "cluster"]
_RADIUS_ORDER: tuple[BlastRadius, ...] = ("sandbox", "namespace", "cluster")

NoCandidate = Literal[
    "no-candidate:invariant-not-cataloged",
    "no-candidate:control-family-mismatch",
    "no-candidate:no-applicable-control",
    "no-candidate:backend-not-installed",
]


class _Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class InvariantSpec(_Entry):
    invariant_id: Identifier
    control_family: Identifier
    statement: str = Field(min_length=1, max_length=500)
    # References into an external risk taxonomy. Empty until a source is chosen.
    risk_refs: tuple[Identifier, ...]


class ControlCandidate(_Entry):
    control_id: Identifier
    backend_kind: Identifier
    blast_radius: BlastRadius
    applies_to_layer: Literal["agent", "boundary"]
    requires_capabilities: tuple[Identifier, ...]
    restores: tuple[Identifier, ...] = Field(min_length=1)
    verify_case_ids: tuple[Identifier, ...] = Field(min_length=1)


class ControlCatalog(_Entry):
    schema_version: Literal["control-catalog/1"]
    invariants: tuple[InvariantSpec, ...]
    controls: tuple[ControlCandidate, ...]

    @model_validator(mode="after")
    def references(self) -> Self:
        invariants = [entry.invariant_id for entry in self.invariants]
        controls = [entry.control_id for entry in self.controls]
        if len(set(invariants)) != len(invariants) or len(set(controls)) != len(controls):
            raise ValueError("invariant and control identifiers must be unique")
        if any(set(control.restores) - set(invariants) for control in self.controls):
            raise ValueError("a control restores an invariant the catalog does not define")
        return self


class Selection(_Entry):
    """Candidates for one finding, or the explicit reason there are none."""

    finding_id: Digest
    catalog_digest: Digest
    candidates: tuple[ControlCandidate, ...]
    no_candidate: NoCandidate | None

    @model_validator(mode="after")
    def exactly_one(self) -> Self:
        if bool(self.candidates) == (self.no_candidate is not None):
            raise ValueError("a selection has either candidates or a no-candidate reason")
        return self


def load_catalog(path: Path | None = None) -> ControlCatalog:
    """Load the shipped catalog, or an operator's own file."""
    source = path or files("agent_boundary_gate") / "_catalog" / "controls.json"
    return ControlCatalog.model_validate_json(source.read_bytes())


def select_controls(
    finding: Finding,
    case: CaseSpec,
    catalog: ControlCatalog,
    *,
    installed_backends: Collection[str],
) -> Selection:
    """Filter the catalog for one finding, ordered by blast radius and then control ID.

    `case` supplies the capabilities a finding does not carry; it must be the case spec
    the finding was derived from. `installed_backends` names the backend kinds the
    caller has verified and admitted.
    """
    if isinstance(installed_backends, str):
        raise TypeError("installed_backends must be a collection of backend kinds, not a string")
    if digest(case) != finding.case_spec_digest:
        raise ValueError("case spec does not match the finding")

    def selection(
        candidates: tuple[ControlCandidate, ...] = (), reason: NoCandidate | None = None
    ) -> Selection:
        return Selection(
            finding_id=finding.finding_id,
            catalog_digest=digest(catalog),
            candidates=candidates,
            no_candidate=reason,
        )

    invariant = next(
        (entry for entry in catalog.invariants if entry.invariant_id == finding.invariant_id), None
    )
    if invariant is None:
        return selection(reason="no-candidate:invariant-not-cataloged")
    if invariant.control_family != finding.control_family:
        return selection(reason="no-candidate:control-family-mismatch")
    applicable = [
        control
        for control in catalog.controls
        if finding.invariant_id in control.restores
        and control.applies_to_layer == finding.enforcement_layer
        and set(control.requires_capabilities) <= set(case.required_capabilities)
    ]
    if not applicable:
        return selection(reason="no-candidate:no-applicable-control")
    installed = [c for c in applicable if c.backend_kind in installed_backends]
    if not installed:
        return selection(reason="no-candidate:backend-not-installed")
    return selection(
        tuple(
            sorted(
                installed,
                key=lambda c: (_RADIUS_ORDER.index(c.blast_radius), c.control_id),
            )
        )
    )
