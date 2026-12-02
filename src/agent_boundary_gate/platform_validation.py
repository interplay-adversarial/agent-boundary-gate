"""Check a rendered policy against the base with OpenShell's standalone policy prover.

`OpenShellPolicyBackend.validate` is a structural check we wrote. This module asks the
platform's own tool the same question: is every authority in the rendered policy already
in the base policy? It runs `openshell-prover check <candidate> --boundary <base>` on two
private files and maps the result onto fixed reasons.

What this is, from the prover's published documentation (not yet exercised against a real
prover binary here, so the tests use stand-in executables):

- The prover is offline. It reads two local files, needs no gateway and applies nothing.
- Exit 0 means `within_boundary`. Exit 1 is `exceeds_boundary`, 2 an error, 3 unsupported
  or inconclusive. Only exit 0 is a pass, and this module treats everything else as a
  failure.
- A pass covers only the policy features the prover models, listed in its `coverage`
  domains. This module requires the domains the rendered changes touch to be listed, and
  it still does not say the policy is enforced by a running sandbox.

Running the prover executes a third-party binary. The caller pins its SHA-256 digest; the
bytes that were hashed are the bytes that run, from a private snapshot, with a minimal
environment, a time limit and a bounded output. Nothing here applies a policy, reaches a
gateway or can change a gate decision, and `release_eligible` stays false.

Open points to settle in a lab run: whether the prover accepts JSON as YAML (the
candidate files are canonical JSON, which is valid YAML 1.2), and which stream carries its
JSON output (only stdout is read). Both fail closed: a rejected input is exit 2, and
output that cannot be read is `output-not-json`.
"""

import hashlib
import json
import math
import re
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, model_validator

from agent_boundary_gate.contracts import Digest
from agent_boundary_gate.doctor import read_regular_input
from agent_boundary_gate.evidence import json_bytes
from agent_boundary_gate.mitigation import PolicyDocument, RenderedArtifact
from agent_boundary_gate.process import AttemptStopped, bounded_process

PlatformReason = Literal[
    "prover-unreadable",
    "prover-digest-mismatch",
    "prover-start-failed",
    "prover-timeout",
    "prover-output-limit",
    "prover-stopped",
    "exceeds-boundary",
    "prover-error",
    "unsupported-or-inconclusive",
    "unexpected-exit",
    "output-not-json",
    "result-mismatch",
    "coverage-incomplete",
]

# The prover's own names for the policy areas it checks.
_DOMAIN_FOR_ACTION = {
    "remove-endpoint": "network_l4",
    "remove-policy": "network_l4",
    "remove-path": "filesystem",
}
_EXIT_REASON: dict[int, PlatformReason] = {
    1: "exceeds-boundary",
    2: "prover-error",
    3: "unsupported-or-inconclusive",
}
_STOP_REASON: dict[str, PlatformReason] = {
    "timeout": "prover-timeout",
    "output-limit": "prover-output-limit",
}
_PROVER_LIMIT = 64 * 1024 * 1024


class PlatformValidation(BaseModel):
    """The prover's verdict on one rendered artifact. Immutable; never a release authority."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    schema_version: Literal["platform-validation/1"] = "platform-validation/1"
    validated_by: Literal["openshell-prover"] = "openshell-prover"
    prover_digest: Digest
    artifact_content_digest: Digest
    base_content_digest: Digest
    status: Literal["within-boundary", "not-within-boundary"]
    reasons: tuple[PlatformReason, ...]
    # The policy areas the prover reports it checked.
    coverage_domains: tuple[str, ...]
    # The prover models policy, not a running sandbox.
    enforcement_checked: Literal[False] = False
    release_eligible: Literal[False] = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status == "within-boundary") != (not self.reasons):
            raise ValueError("a platform validation passes exactly when it has no reasons")
        return self


def validate_with_prover(
    artifact: RenderedArtifact,
    base: PolicyDocument,
    *,
    executable: Path,
    executable_digest: str,
    timeout_seconds: float = 15.0,
) -> PlatformValidation:
    """Ask `openshell-prover` whether `artifact` allows nothing beyond `base`.

    Malformed arguments, or an artifact built for another base, raise `ValueError`. Any
    other problem (an unreadable or wrong prover, a timeout, a verdict other than
    `within_boundary`) returns `not-within-boundary` with allowlisted reasons.
    """
    if (
        not re.fullmatch(r"sha256:[0-9a-f]{64}", executable_digest)
        or isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or not 0 < timeout_seconds <= 60
    ):
        raise ValueError("invalid-platform-validation-input")
    if artifact.base_content_digest != base.content_digest:
        raise ValueError("artifact was not rendered from this base")

    def result(
        reasons: tuple[PlatformReason, ...], domains: tuple[str, ...] = ()
    ) -> PlatformValidation:
        return PlatformValidation(
            prover_digest=executable_digest,
            artifact_content_digest=artifact.content_digest,
            base_content_digest=base.content_digest,
            status="not-within-boundary" if reasons else "within-boundary",
            reasons=reasons,
            coverage_domains=domains,
        )

    try:
        raw = read_regular_input(executable, limit=_PROVER_LIMIT)
    except (OSError, ValueError):
        return result(("prover-unreadable",))
    if "sha256:" + hashlib.sha256(raw).hexdigest() != executable_digest:
        return result(("prover-digest-mismatch",))
    deadline = time.monotonic() + timeout_seconds
    try:
        with tempfile.TemporaryDirectory(prefix="gate-prover-") as private:
            directory = Path(private)
            # Execute the bytes we hashed, not the original path after checking it.
            snapshot = directory / "openshell-prover"
            snapshot.write_bytes(raw)
            snapshot.chmod(0o500)
            candidate, boundary = directory / "candidate.yaml", directory / "boundary.yaml"
            candidate.write_bytes(artifact.content.encode("utf-8"))
            boundary.write_bytes(json_bytes(base.document))
            process = bounded_process(
                [
                    str(snapshot),
                    "check",
                    str(candidate),
                    "--boundary",
                    str(boundary),
                    "--output",
                    "json",
                ],
                deadline=deadline,
                cancelled=Event(),
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
    except AttemptStopped as stopped:
        return result((_STOP_REASON.get(stopped.reason, "prover-stopped"),))
    except OSError:
        return result(("prover-start-failed",))
    if process.returncode in _EXIT_REASON:
        return result((_EXIT_REASON[process.returncode],))
    if process.returncode != 0:
        return result(("unexpected-exit",))
    return _read_pass(process.stdout, artifact, result)


def _read_pass(
    stdout: bytes,
    artifact: RenderedArtifact,
    result: Callable[..., PlatformValidation],
) -> PlatformValidation:
    """Exit 0 is a pass only if the output says so and covers what the artifact changed."""
    try:
        report = json.loads(stdout)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return result(("output-not-json",))
    if not isinstance(report, dict):
        return result(("output-not-json",))
    coverage = report.get("coverage")
    domains = coverage.get("domains") if isinstance(coverage, dict) else None
    listed = (
        tuple(sorted(d for d in domains if isinstance(d, str))) if isinstance(domains, list) else ()
    )
    if report.get("result") != "within_boundary":
        return result(("result-mismatch",), listed)
    # An action with no known domain cannot be shown covered, so it fails the check below
    # instead of raising; the change vocabulary is closed today but may grow.
    needed = {_DOMAIN_FOR_ACTION.get(c.action) for c in artifact.changes}
    if not needed <= set(listed):
        return result(("coverage-incomplete",), listed)
    return result((), listed)


__all__ = ["PlatformReason", "PlatformValidation", "validate_with_prover"]
