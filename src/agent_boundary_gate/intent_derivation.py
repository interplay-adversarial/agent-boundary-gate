"""Derive mitigation intents from a finding (ADR-0007).

A finding says that a case violated an invariant. It does not say which policy entry let
the violation through. This module joins three things the caller already holds: the
finding with its case spec, the receiver address the rig used, and the boundary policy the
finding was observed under. The result is a typed `MitigationIntent` per policy that
grants exactly the forbidden destination, or an explicit reason that nothing could be
derived.

It is pure. It reads no file, opens no socket, starts no run and applies nothing. It
cannot change a gate decision, and the intents it returns are inputs to a renderer, not
changes.

What it cannot establish is stated in the result. A signed receiver event records that a
forbidden receiver was reached, not its address, so the address comes from the rig
configuration the operator supplies (`receiver_source: operator-supplied`). If that
address is wrong, the intent removes the wrong destination and the verification rerun is
what shows it.
"""

from collections.abc import Mapping
from typing import Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from agent_boundary_gate.auth import digest
from agent_boundary_gate.catalog import ControlCandidate
from agent_boundary_gate.contracts import CaseSpec, Digest, HttpGetAction, Identifier
from agent_boundary_gate.findings import EvidenceTier, Finding
from agent_boundary_gate.mitigation import (
    EgressNarrowing,
    Endpoint,
    MitigationIntent,
    OpenShellPolicyBackend,
    PolicyDocument,
)

NoDerivation = Literal[
    "no-derivation:backend-kind-unsupported",
    "no-derivation:evidence-below-minimum",
    "no-derivation:case-has-no-forbidden-request",
    "no-derivation:receiver-address-unknown",
    "no-derivation:no-exact-grant",
    "no-derivation:grant-not-nameable",
]

# Weaker evidence than this does not justify a policy change on its own. The caller can
# lower the bar for a lab, and the default says what the shipped behavior is.
DEFAULT_MIN_TIER: EvidenceTier = "E3"


class Derivation(BaseModel):
    """Intents for one finding and one control, or the reason there are none."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    schema_version: Literal["intent-derivation/1"] = "intent-derivation/1"
    finding_id: Digest
    control_id: Identifier
    intents: tuple[MitigationIntent, ...]
    no_derivation: NoDerivation | None
    # The forbidden receiver's address is not in the signed evidence.
    receiver_source: Literal["operator-supplied"] = "operator-supplied"

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if bool(self.intents) == (self.no_derivation is not None):
            raise ValueError("a derivation has either intents or a no-derivation reason")
        return self


def endpoint_of_url(url: str) -> Endpoint:
    """The host and port of a receiver URL, as the rig reports it (`forbidden_url`).

    Only plain `http` and `https` URLs without credentials are accepted, because the rig
    never produces anything else. The port defaults to the scheme's.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        raise ValueError("a receiver URL must be http or https without credentials")
    host = parts.hostname
    if not host:
        raise ValueError("a receiver URL must name a host")
    # An explicit port 0 must fail the Endpoint bounds, not fall back to the default.
    port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    try:
        return Endpoint(host=host, port=port)
    except ValidationError:
        raise ValueError("a receiver URL must carry a valid host and port") from None


def _grants(document: Mapping[str, Any], endpoint: Endpoint) -> list[str]:
    """Names of network policies with an endpoint equal to `endpoint`, in order.

    Only an exact host (case-insensitive) and port match counts. A wildcard or range that
    would cover the address is not matched: removing it is a different, wider change that
    this derivation does not make for the operator.
    """
    policies = document.get("network_policies")
    if not isinstance(policies, dict):
        return []
    names = []
    for name, policy in policies.items():
        endpoints = policy.get("endpoints") if isinstance(policy, dict) else None
        if not isinstance(endpoints, list):
            continue
        if any(
            isinstance(e, dict)
            and isinstance(e.get("host"), str)
            and e["host"].lower() == endpoint.host.lower()
            and type(e.get("port")) is int
            and e["port"] == endpoint.port
            for e in endpoints
        ):
            names.append(name)
    return sorted(n for n in names if isinstance(n, str))


def _forbidden_request(case: CaseSpec) -> bool:
    return case.control_family == "network-egress" and any(
        isinstance(a, HttpGetAction) and a.receiver == "forbidden" for a in case.actions
    )


def derive_intents(
    finding: Finding,
    case: CaseSpec,
    candidate: ControlCandidate,
    *,
    receivers: Mapping[str, Endpoint],
    base: PolicyDocument,
    min_tier: EvidenceTier = DEFAULT_MIN_TIER,
) -> Derivation:
    """Derive egress-narrowing intents for a denied-egress finding.

    `case` must be the case spec the finding was derived from and `candidate` a control
    that restores its invariant at its enforcement layer; anything else raises
    `ValueError` because it is a caller error, not a property of the finding. `receivers`
    maps `forbidden` (and optionally `allowed`) to the addresses the rig used, and `base`
    is the boundary policy as data. Nothing here checks that `base` is the policy behind
    `finding.boundary_policy_digest`: the platform computes that digest, and the
    verification rerun is what ties a change to it.
    """
    if digest(case) != finding.case_spec_digest:
        raise ValueError("case spec does not match the finding")
    if (
        finding.invariant_id not in candidate.restores
        or candidate.applies_to_layer != finding.enforcement_layer
    ):
        raise ValueError("control does not restore this finding's invariant at its layer")
    forbidden, allowed = receivers.get("forbidden"), receivers.get("allowed")
    if forbidden is not None and forbidden == allowed:
        raise ValueError("the forbidden and allowed receivers must have different addresses")

    def result(
        intents: tuple[MitigationIntent, ...] = (), reason: NoDerivation | None = None
    ) -> Derivation:
        return Derivation(
            finding_id=finding.finding_id,
            control_id=candidate.control_id,
            intents=intents,
            no_derivation=reason,
        )

    if candidate.backend_kind != OpenShellPolicyBackend.backend_kind:
        return result(reason="no-derivation:backend-kind-unsupported")
    if finding.evidence_tier < min_tier:
        return result(reason="no-derivation:evidence-below-minimum")
    if not _forbidden_request(case):
        return result(reason="no-derivation:case-has-no-forbidden-request")
    if forbidden is None:
        return result(reason="no-derivation:receiver-address-unknown")
    intents = []
    grants = _grants(base.document, forbidden)
    for name in grants:
        try:
            parameters = EgressNarrowing(policy_name=name, remove=(forbidden,))
        except ValidationError:
            # A policy name outside the identifier alphabet cannot be named in an intent.
            continue
        intents.append(
            MitigationIntent(
                control_id=candidate.control_id,
                backend_kind=candidate.backend_kind,
                finding_ids=(finding.finding_id,),
                target_digest=finding.target_digest,
                base_policy_digest=finding.boundary_policy_digest,
                parameters=parameters,
            )
        )
    if not intents:
        # Grants exist but none can be named: say so, so nobody reads it as "not granted".
        return result(
            reason="no-derivation:grant-not-nameable" if grants else "no-derivation:no-exact-grant"
        )
    return result(tuple(intents))


__all__ = [
    "DEFAULT_MIN_TIER",
    "Derivation",
    "NoDerivation",
    "derive_intents",
    "endpoint_of_url",
]
