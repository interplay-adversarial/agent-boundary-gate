# Mitigation backends

A mitigation backend turns a control candidate from the [catalog](control-catalog.md) into
a **candidate policy change** that a person can review
([ADR-0007](adr/0007-pluggable-mitigation-and-advisory-backends.md)). Everything in
`agent_boundary_gate.mitigation` is a pure function over data: it reads no file, runs no
command, opens no socket and applies nothing. A rendered artifact is untrusted data until a
person reviews it and a verification run confirms it.

```python
from agent_boundary_gate.mitigation import (
    EgressNarrowing, Endpoint, MitigationIntent, OpenShellPolicyBackend, PolicyDocument,
)

backend = OpenShellPolicyBackend()
base = PolicyDocument.of(current_policy)          # the policy as data, with our own digest
intent = MitigationIntent(
    control_id="openshell-egress-narrow", backend_kind="openshell-policy",
    finding_ids=(finding.finding_id,), target_digest=finding.target_digest,
    base_policy_digest=finding.boundary_policy_digest,
    parameters=EgressNarrowing(policy_name="forbidden", remove=(Endpoint(host="192.0.2.9", port=9090),)),
)
artifact = backend.render(intent, base)
assert backend.validate(artifact, base).ok
```

## The intent vocabulary is closed and only removes permissions

| Kind | Parameters | Effect on the base policy |
| --- | --- | --- |
| `egress-allowlist-narrowing` | `policy_name`, `remove` (host and port, up to 32) | Removes those destinations from one network policy. A policy left with no destination is removed. |
| `filesystem-deny` | `paths` (absolute, up to 32) | Removes each path, and every grant under it, from `read_only` and `read_write`. |

An intent carries no command, script or code, and unknown kinds or fields are rejected.
Adding a kind is a reviewed schema change.

## Deriving intents from a finding

`derive_intents` turns a denied-egress finding into `egress-allowlist-narrowing` intents. A
signed receiver event records that the forbidden receiver was reached, not its address, so
the derivation joins three things the caller holds: the finding with its case spec, the
address the rig used for the forbidden receiver, and the base policy as data.

```python
from agent_boundary_gate.intent_derivation import derive_intents, endpoint_of_url

derivation = derive_intents(
    finding, case, selection.candidates[0],
    receivers={"forbidden": endpoint_of_url(snapshot.forbidden_url)},
    base=PolicyDocument.of(current_policy),
)
for intent in derivation.intents:
    artifact = backend.render(intent, base)
```

It returns one intent per network policy that grants exactly the forbidden host and port,
in name order, or a `no_derivation` reason:

| Reason | Meaning |
| --- | --- |
| `no-derivation:backend-kind-unsupported` | The candidate is for a backend kind this derivation does not handle |
| `no-derivation:evidence-below-minimum` | The finding's evidence tier is under `min_tier` (default `E3`) |
| `no-derivation:case-has-no-forbidden-request` | The case is not a network-egress case with a request to the forbidden receiver |
| `no-derivation:receiver-address-unknown` | No `forbidden` address was supplied |
| `no-derivation:no-exact-grant` | No policy has an endpoint equal to the address |
| `no-derivation:grant-not-nameable` | A policy grants the address, but its name is outside the identifier alphabet, so an intent cannot name it; a person edits that policy |

Only an exact host (case-insensitive) and port match counts. A wildcard or range that would
cover the address is not matched, because removing it is a wider change than the finding
shows; a person decides that. A policy whose name falls outside the identifier alphabet
cannot be named in an intent and is skipped; if it was the only grant, the reason says so. A finding whose case, control or receivers do
not belong together raises `ValueError`.

The result records `receiver_source: operator-supplied`. The address is not in the signed
evidence, so a wrong address yields an intent that removes the wrong destination; the
[verification rerun](verification.md) is what shows it. Nothing checks that the base policy
is the one behind the finding's `boundary_policy_digest`.

## Platform validation with the OpenShell prover

`validate` is our own structural check. `validate_with_prover` asks the platform's tool the
same question: OpenShell publishes a standalone `openshell-prover` that reads two local files
and reports whether a candidate policy allows anything beyond a boundary policy. It is
offline, needs no gateway and applies nothing. The wrapper runs
`openshell-prover check <rendered> --boundary <base> --output json` on private copies.

```python
from agent_boundary_gate.platform_validation import validate_with_prover

check = validate_with_prover(
    artifact, base,
    executable=prover_path, executable_digest=prover_digest,   # pin from the release checksums
)
assert check.status == "within-boundary"
```

- **Pinned and snapshotted.** The caller supplies the prover's SHA-256. The bytes that were
  hashed are written to a private directory and run from there, with a minimal environment,
  a time limit (default 15 s, at most 60 s) and bounded output.
- **Only a clean verdict passes.** Exit 0 with `result: within_boundary` and, in
  `coverage.domains`, every area the artifact's changes touch (`network_l4` for endpoint and
  policy removals, `filesystem` for path removals). Exit 1 is `exceeds-boundary`, 2
  `prover-error`, 3 `unsupported-or-inconclusive`, anything else `unexpected-exit`. A missing,
  special or wrong-digest prover, a timeout or oversized output each has its own reason, and
  none of them raises.
- **Both checks are worth running.** The prover models a subset of policy (it reports
  `unsupported` for several shapes, such as nested filesystem paths and wildcard hosts that
  share a port), and the structural check is stricter about what else may change. Treat a
  rendered artifact as validated when both pass.

It does not establish that a running sandbox enforces the policy (`enforcement_checked` is
false), and it never makes a release eligible. Facts above come from the prover's
documentation; the tests use stand-in executables because no prover binary has been run here.
Two things to settle in a lab run: whether the prover accepts the canonical JSON as YAML,
and which stream carries its JSON output (only stdout is read). Both fail closed.

## Failure is explicit

`render` raises `MitigationError` with one allowlisted reason and keeps no partial artifact.
The reason never contains policy content.

| Reason | Meaning |
| --- | --- |
| `no-change` | The base already lacks everything the intent removes. |
| `policy-not-found` | The named network policy is not in the base. |
| `ancestor-grant-remains` | A directory above the denied path stays granted, so removing grants cannot deny it. The renderer fails instead of emitting a policy that does nothing. |
| `base-invalid` | The base is missing the section the intent changes, or is malformed or oversized. |
| `intent-kind-unsupported` | The intent is for another backend kind. |
| `artifact-too-large` | The output exceeds 64 KiB. |

## Validation does not trust the renderer

`validate(artifact, base)` re-checks the output against the base. It passes only when the
artifact is the base with network destinations or filesystem grants **removed**, at least
one removal, and nothing else changed. The check is deliberately conservative: a policy's
`binaries`, `landlock`, `version`, `include_workdir` and every other field must be
identical, because removing them could change what the platform assumes. A policy left
with no destinations is rejected, and so is an artifact that is not valid JSON (including
nesting deep enough to exhaust the parser), was built for a different base, or equals the base.

`validate` also recomputes the diff from the base and the content and compares it with
`artifact.changes`, so the list a reviewer reads is the removal the content actually
performs. A mismatch is `changes-mismatch`. An artifact must carry at least one change, and
a removal with more than 128 changes fails to render as `artifact-too-large` instead of
being truncated.

Reasons: `not-narrower`, `no-change`, `base-mismatch`, `changes-mismatch`, `artifact-not-json`. An artifact whose
content does not match its digest, or exceeds 64 KiB, cannot be constructed at all.

## What this does not do yet

- **Running the platform validation.** `validate` is structural, and the report says so
  (`validated_by`). [The prover wrapper](#platform-validation-with-the-openshell-prover) is built
  but has not run against a real prover binary.
- **Digest of the base.** The platform computes the boundary policy digest, so the
  renderer cannot check that the `PolicyDocument` it was given is the policy behind
  `base_policy_digest`. `PolicyDocument.content_digest` is our own digest of the supplied
  data. A verification run is what ties a change to the platform's digest.
- **Running the verification.** [Verifying a rerun](verification.md) and [planning the rerun
  dispatch](verification.md#planning-the-rerun) are built; nothing starts the run. That needs a
  rig with the changed policy applied.
- **Pin-verified loading** of third-party backends. The shipped backend is in the package;
  nothing is imported by name or discovered. Third-party backends are **not supported**. The
  design (separate locked environment behind a subprocess, sandboxed to keep it off the
  network) and the jobs not done are in [Third-party mitigation backends](third-party-backends.md).
- **Applying the change.** Out of scope on purpose. A person or an applier script the
  operator owns does it, and [what it must do and how Gate treats it](applying-mitigations.md)
  is written down.
- **Output format.** The artifact is canonical JSON. A reviewer converts it into the
  policy file the platform reads as part of the reviewed change.
- **Deriving filesystem intents.** Intents for denied egress are derived (above). No case family
  yet records a path in its evidence, so `filesystem-deny` intents are still supplied by the caller.
- Guardrail configuration and OVN-Kubernetes network policy backends.

Blast radius in the catalog only orders candidates. This module does not compute it.
