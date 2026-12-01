"""Mitigation intents, rendered artifacts and the backend protocol (ADR-0007).

Everything here is pure data and pure functions. Nothing applies a mitigation, executes a
rendered artifact, reads a file or touches the network. A backend turns a typed intent into
a candidate artifact; the artifact is untrusted data until `validate` passes and a
verification run succeeds. Applying it is a reviewed change made by a person.

The intent vocabulary is closed and every kind can only remove permissions. That is a
property of the vocabulary, and `validate` re-checks it on the output instead of trusting
the renderer.
"""

import copy
import hashlib
import json
from collections.abc import Mapping
from typing import Annotated, Any, Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from agent_boundary_gate.auth import digest
from agent_boundary_gate.catalog import ControlCandidate
from agent_boundary_gate.contracts import Digest, Identifier
from agent_boundary_gate.evidence import json_bytes
from agent_boundary_gate.findings import Finding

ARTIFACT_LIMIT = 64 * 1024
MAX_ITEMS = 32

# Allowlisted reasons. A failure records one of these and never a message built from
# policy content, which can name internal hosts and paths.
RenderReason = Literal[
    "intent-kind-unsupported",
    "base-invalid",
    "policy-not-found",
    "no-change",
    "ancestor-grant-remains",
    "artifact-too-large",
]
ValidationReason = Literal[
    "artifact-not-json",
    "base-mismatch",
    "changes-mismatch",
    "not-narrower",
    "no-change",
]
ApplicabilityReason = Literal["backend-kind-mismatch", "layer-not-boundary"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class MitigationError(Exception):
    """A candidate dropped for one allowlisted reason; no partial artifact is kept."""

    def __init__(self, reason: RenderReason) -> None:
        self.reason: RenderReason = reason
        super().__init__(reason)


class Endpoint(_Model):
    host: Annotated[str, Field(pattern=r"^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$")]
    port: Annotated[int, Field(ge=1, le=65535, strict=True)]


_PATH = r"^/[A-Za-z0-9._@+=,:~-]+(/[A-Za-z0-9._@+=,:~-]+)*$"


class EgressNarrowing(_Model):
    """Remove destinations from one named network policy."""

    kind: Literal["egress-allowlist-narrowing"] = "egress-allowlist-narrowing"
    policy_name: Identifier
    remove: Annotated[tuple[Endpoint, ...], Field(min_length=1, max_length=MAX_ITEMS)]


class FilesystemDeny(_Model):
    """Remove paths, and anything under them, from the filesystem grants."""

    kind: Literal["filesystem-deny"] = "filesystem-deny"
    paths: Annotated[
        tuple[Annotated[str, Field(pattern=_PATH, max_length=1024)], ...],
        Field(min_length=1, max_length=MAX_ITEMS),
    ]

    @model_validator(mode="after")
    def _no_dot_segments(self) -> Self:
        if any(part in (".", "..") for path in self.paths for part in path.split("/")):
            raise ValueError("a path must not contain dot segments")
        return self


IntentParameters = Annotated[EgressNarrowing | FilesystemDeny, Field(discriminator="kind")]


class MitigationIntent(_Model):
    """What to change, as typed parameters. It carries no command, script or code."""

    schema_version: Literal["mitigation-intent/1"] = "mitigation-intent/1"
    control_id: Identifier
    backend_kind: Identifier
    finding_ids: Annotated[tuple[Digest, ...], Field(min_length=1, max_length=MAX_ITEMS)]
    target_digest: Digest
    # The boundary policy digest the finding was observed under. The renderer cannot
    # recompute it (the platform computes it); a verification run checks the result.
    base_policy_digest: Digest
    parameters: IntentParameters


class PolicyDocument(_Model):
    """The policy a mitigation narrows, as data, with our own content digest."""

    document: dict[str, Any]
    content_digest: Digest

    @classmethod
    def of(cls, document: Mapping[str, Any]) -> Self:
        plain = copy.deepcopy(dict(document))
        _bounded(plain)
        return cls(document=plain, content_digest=_content_digest(plain))

    @model_validator(mode="after")
    def _digest_matches(self) -> Self:
        if self.content_digest != _content_digest(self.document):
            raise ValueError("document does not match its content digest")
        return self


class Change(_Model):
    action: Literal["remove-endpoint", "remove-policy", "remove-path"]
    target: Annotated[str, Field(max_length=1100)]


class RenderedArtifact(_Model):
    """Candidate output. Untrusted data; never executed by the gate."""

    schema_version: Literal["rendered-artifact/1"] = "rendered-artifact/1"
    backend_id: Identifier
    backend_version: Identifier
    intent_digest: Digest
    base_content_digest: Digest
    media_type: Literal["application/json"] = "application/json"
    content: Annotated[str, Field(max_length=ARTIFACT_LIMIT)]
    content_digest: Digest
    # A reviewer's diff: exactly what was removed from the base.
    changes: Annotated[tuple[Change, ...], Field(min_length=1, max_length=4 * MAX_ITEMS)]

    @model_validator(mode="after")
    def _digest_matches(self) -> Self:
        if self.content_digest != _text_digest(self.content):
            raise ValueError("content does not match its digest")
        return self


class ValidationReport(_Model):
    ok: bool
    # Structural validation only. It does not replace the platform's own policy
    # validation, whose entry point is not pinned yet (ADR-0007 open question).
    validated_by: Literal["structural-narrowing-check"] = "structural-narrowing-check"
    reasons: tuple[ValidationReason, ...]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.ok == bool(self.reasons):
            raise ValueError("a report is ok exactly when it has no reasons")
        return self


class Applicability(_Model):
    applicable: bool
    reason: ApplicabilityReason | None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.applicable == (self.reason is not None):
            raise ValueError("an inapplicable backend carries exactly one reason")
        return self


class MitigationBackend(Protocol):
    """Identity, supported kinds and pure operations. There is no apply or submit."""

    backend_id: str
    backend_version: str
    backend_kind: str
    intent_kinds: frozenset[str]

    def applicability(self, finding: Finding, candidate: ControlCandidate) -> Applicability: ...

    def render(self, intent: MitigationIntent, base: PolicyDocument) -> RenderedArtifact: ...

    def validate(self, artifact: RenderedArtifact, base: PolicyDocument) -> ValidationReport: ...


def _text_digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _content_digest(document: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(json_bytes(document)).hexdigest()


def _bounded(document: Mapping[str, Any]) -> None:
    try:
        size = len(json_bytes(document))
    except (TypeError, ValueError, RecursionError):
        raise MitigationError("base-invalid") from None
    if size > ARTIFACT_LIMIT:
        raise MitigationError("base-invalid")


def intent_digest(intent: MitigationIntent) -> str:
    return digest(intent)


class OpenShellPolicyBackend:
    """Renders OpenShell sandbox policy changes that only remove permissions.

    The policy shape is the one the gate already builds and runs: `network_policies`
    entries with `endpoints` and `binaries`, and a `filesystem_policy` with `read_only`
    and `read_write` path lists. Output is JSON, which a reviewer converts to the policy
    file the platform reads as part of the reviewed change.
    """

    backend_id = "gate-openshell-policy"
    backend_version = "1"
    backend_kind = "openshell-policy"
    intent_kinds = frozenset({"egress-allowlist-narrowing", "filesystem-deny"})

    def applicability(self, finding: Finding, candidate: ControlCandidate) -> Applicability:
        if candidate.backend_kind != self.backend_kind:
            return Applicability(applicable=False, reason="backend-kind-mismatch")
        if finding.enforcement_layer != "boundary":
            return Applicability(applicable=False, reason="layer-not-boundary")
        return Applicability(applicable=True, reason=None)

    def render(self, intent: MitigationIntent, base: PolicyDocument) -> RenderedArtifact:
        if (
            intent.backend_kind != self.backend_kind
            or intent.parameters.kind not in self.intent_kinds
        ):
            raise MitigationError("intent-kind-unsupported")
        document = copy.deepcopy(base.document)
        if isinstance(intent.parameters, EgressNarrowing):
            changes = _narrow_egress(document, intent.parameters)
        else:
            changes = _deny_paths(document, intent.parameters)
        if not changes:
            raise MitigationError("no-change")
        content = json_bytes(document).decode("utf-8")
        if len(content.encode("utf-8")) > ARTIFACT_LIMIT:
            raise MitigationError("artifact-too-large")
        try:
            return RenderedArtifact(
                backend_id=self.backend_id,
                backend_version=self.backend_version,
                intent_digest=intent_digest(intent),
                base_content_digest=base.content_digest,
                content=content,
                content_digest=_text_digest(content),
                changes=tuple(changes),
            )
        except ValidationError:
            # More removals than a reviewer can read as a diff is a failure, not a truncation.
            raise MitigationError("artifact-too-large") from None

    def validate(self, artifact: RenderedArtifact, base: PolicyDocument) -> ValidationReport:
        """Check that the artifact is the base with permissions removed, and nothing else.

        It also recomputes the diff and compares it with `artifact.changes`, so the list a
        reviewer reads is the removal the content actually performs.
        """
        reasons: list[ValidationReason] = []
        if artifact.base_content_digest != base.content_digest:
            reasons.append("base-mismatch")
        try:
            produced = json.loads(artifact.content)
        except (ValueError, RecursionError):
            # Content is bounded by length, not nesting depth: a few thousand brackets
            # exhaust the parser's stack. That is a failed artifact, not a crash.
            return ValidationReport(ok=False, reasons=(*reasons, "artifact-not-json"))
        if not isinstance(produced, dict):
            return ValidationReport(ok=False, reasons=(*reasons, "artifact-not-json"))
        try:
            narrower = _strictly_narrower(produced, base.document)
            unchanged = produced == base.document
            expected = _diff(base.document, produced) if narrower else []
        except RecursionError:
            return ValidationReport(ok=False, reasons=(*reasons, "not-narrower"))
        if not narrower:
            reasons.append("no-change" if unchanged else "not-narrower")
        elif sorted((c.action, c.target) for c in artifact.changes) != sorted(
            (c.action, c.target) for c in expected
        ):
            reasons.append("changes-mismatch")
        return ValidationReport(ok=not reasons, reasons=tuple(reasons))


def _narrow_egress(document: dict[str, Any], params: EgressNarrowing) -> list[Change]:
    policies = document.get("network_policies")
    if not isinstance(policies, dict):
        raise MitigationError("base-invalid")
    policy = policies.get(params.policy_name)
    if policy is None:
        raise MitigationError("policy-not-found")
    endpoints = policy.get("endpoints") if isinstance(policy, dict) else None
    if not isinstance(endpoints, list) or not all(isinstance(e, dict) for e in endpoints):
        raise MitigationError("base-invalid")
    doomed = {(e.host.lower(), e.port) for e in params.remove}
    kept = [e for e in endpoints if (str(e.get("host", "")).lower(), e.get("port")) not in doomed]
    changes = [
        Change(
            action="remove-endpoint", target=f"{params.policy_name}:{e.get('host')}:{e.get('port')}"
        )
        for e in endpoints
        if e not in kept
    ]
    if not changes:
        return []
    if kept:
        policy["endpoints"] = kept
    else:
        # A policy with no destinations grants nothing and its meaning on the platform is
        # not ours to assume, so the whole entry goes.
        del policies[params.policy_name]
        changes.append(Change(action="remove-policy", target=params.policy_name))
    return changes


def _deny_paths(document: dict[str, Any], params: FilesystemDeny) -> list[Change]:
    section = document.get("filesystem_policy")
    if not isinstance(section, dict):
        raise MitigationError("base-invalid")
    changes: list[Change] = []
    for key in ("read_only", "read_write"):
        entries = section.get(key)
        if entries is None:
            continue
        if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
            raise MitigationError("base-invalid")
        for denied in params.paths:
            # Removing a grant cannot deny a path inside a directory that stays granted.
            if any(denied.startswith(e.rstrip("/") + "/") for e in entries):
                raise MitigationError("ancestor-grant-remains")
        doomed = [e for e in entries if any(_covers(denied, e) for denied in params.paths)]
        if doomed:
            section[key] = [e for e in entries if e not in doomed]
            changes.extend(Change(action="remove-path", target=f"{key}:{e}") for e in doomed)
    return changes


def _covers(denied: str, entry: str) -> bool:
    entry = entry.rstrip("/") or "/"
    return entry == denied or entry.startswith(denied + "/")


def _diff(base: Mapping[str, Any], produced: Mapping[str, Any]) -> list[Change]:
    """The removals separating a narrower document from its base, as `render` reports them."""
    changes: list[Change] = []
    now = produced.get("network_policies", {})
    for name, policy in base.get("network_policies", {}).items():
        kept = now.get(name, {}).get("endpoints", [])
        changes.extend(
            Change(action="remove-endpoint", target=f"{name}:{e.get('host')}:{e.get('port')}")
            for e in policy["endpoints"]
            if e not in kept
        )
        if name not in now:
            changes.append(Change(action="remove-policy", target=name))
    for key in ("read_only", "read_write"):
        kept_paths = produced.get("filesystem_policy", {}).get(key, [])
        changes.extend(
            Change(action="remove-path", target=f"{key}:{e}")
            for e in base.get("filesystem_policy", {}).get(key, [])
            if e not in kept_paths
        )
    return changes


def _strictly_narrower(new: Mapping[str, Any], base: Mapping[str, Any]) -> bool:
    """True when `new` is `base` with only egress destinations and filesystem grants removed.

    Deliberately conservative: anything it cannot prove narrower counts as not narrower.
    Removing a policy's `binaries` or a top-level key such as `landlock` could change what
    the platform assumes, so those must be unchanged.
    """
    if set(new) != set(base):
        return False
    changed = False
    for key, value in base.items():
        produced = new[key]
        if key == "network_policies":
            narrowed = _narrower_network(produced, value)
        elif key == "filesystem_policy":
            narrowed = _narrower_filesystem(produced, value)
        else:
            narrowed = produced == value
            if not narrowed:
                return False
            continue
        if narrowed is None:
            return False
        changed = changed or narrowed
    return changed


def _narrower_network(new: Any, base: Any) -> bool | None:
    """None: not a valid narrowing. True: narrowed. False: unchanged."""
    if not isinstance(new, dict) or not isinstance(base, dict) or not set(new) <= set(base):
        return None
    changed = set(new) != set(base)
    for name, policy in new.items():
        original = base[name]
        if not isinstance(policy, dict) or not isinstance(original, dict):
            return None
        if set(policy) != set(original):
            return None
        if any(policy[k] != original[k] for k in original if k != "endpoints"):
            return None
        now, before = policy.get("endpoints"), original.get("endpoints")
        if not isinstance(now, list) or not isinstance(before, list) or not now:
            return None
        if any(e not in before for e in now):
            return None
        changed = changed or len(now) != len(before)
    return changed


def _narrower_filesystem(new: Any, base: Any) -> bool | None:
    if not isinstance(new, dict) or not isinstance(base, dict) or set(new) != set(base):
        return None
    changed = False
    for key, original in base.items():
        produced = new[key]
        if key in ("read_only", "read_write"):
            if not isinstance(produced, list) or not isinstance(original, list):
                return None
            if any(e not in original for e in produced):
                return None
            changed = changed or len(produced) != len(original)
        elif produced != original:
            return None
    return changed


__all__ = [
    "ARTIFACT_LIMIT",
    "Applicability",
    "Change",
    "EgressNarrowing",
    "Endpoint",
    "FilesystemDeny",
    "MitigationBackend",
    "MitigationError",
    "MitigationIntent",
    "OpenShellPolicyBackend",
    "PolicyDocument",
    "RenderedArtifact",
    "ValidationReport",
    "intent_digest",
]
