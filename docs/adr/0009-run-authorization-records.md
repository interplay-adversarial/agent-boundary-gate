# ADR-0009: Run authorization records are issued by the gate

Status: **withdrawn 2026-12-04.** It was accepted on 2026-12-03 as a design and nothing was
built. William decided that running load needs no authorization key, and Interplay removed
its verifier and the signed-record requirement ([Interplay ADR-0001, "Revision on
2026-12-04"](https://github.com/interplay-adversarial/interplay/blob/main/docs/adr/0001-load-runner-for-aggressive-tempo.md)).
This ADR is kept unchanged below as the record of the design, in case a signed record is
wanted again. It does not authorize sending traffic to any target. Date: 2026-12-03.

Interplay's load runner
([Interplay ADR-0001](https://github.com/interplay-adversarial/interplay/blob/main/docs/adr/0001-load-runner-for-aggressive-tempo.md))
will refuse to send machine-speed traffic unless it holds a signed record that names the
target, a time window and the ceilings. It decided that this gate issues the record and
Interplay only verifies it, with a key that is not the finding ledger's recorder or
approver key. [ADR-0008](0008-adversary-framework-lab-replay.md) already needs "the
authorization record" for a real adversary-framework replay. This ADR defines what that
record is, who may sign it, how a request becomes a record, and how issuance is recorded.

The record is a statement by an operator, approved through this gate. It is not proof that
the operator owns or may test the target. Nothing here can establish that, and the
documentation that ships with the feature must say so in the same words.

## Decision

**1. One record kind, a closed set of purposes.** `run-authorization/1` is a signed,
immutable record with a `purpose` that is `load` today and may gain `adversary-lab` when
ADR-0008 is accepted. Adding a purpose is a reviewed schema change. A verifier refuses a
purpose it was not built for, so a `load` record cannot be presented for a lab run.

Fields (all signed, undeclared fields rejected):

| Field | Meaning |
| --- | --- |
| `authorization_id` | Opaque random 128-bit id. The value Interplay puts in `X-Interplay-Authorization` and a later `detection` observation joins on. |
| `run_id` | Opaque id of the one run this record covers. A record is for one run. |
| `purpose` | `load` (closed vocabulary). |
| `origin` | Scheme, host and port of the target, exactly. No path, no query, no userinfo, no wildcard, no host list. |
| `not_before`, `not_after` | Timezone-aware, normalized to UTC. `not_after - not_before` is at most 3600 seconds. |
| `ceilings` | `max_concurrency`, `max_requests_per_second`, `max_requests`. For `load` only. |
| `identity` | `default` or `pooled`. `pooled` is how a run is allowed to change its user agent. |
| `requester`, `approver` | Identities from the issuer's registry (decision 3). |
| `approval_mode` | `separate` or `self` (decision 3). Signed, so a verifier and the run manifest can see it. |
| `request_digest` | Digest of the request document the approval covered. |
| `key_id`, `issued_at` | Which pinned key signed, and when. `issued_at` is not in the future. |

The signature domain is `agent-boundary-gate/run-authorization/1` followed by a NUL byte,
then the gate's existing canonical JSON (sorted, compact UTF-8; project-specific, not RFC
8785). Ed25519 only. The envelope carries no public key. A record is at most 16 KiB.

**2. A new key role, `authorizer`.** The authorizer key signs run authorizations and nothing
else. It is not a recorder key and not an approver key of the
[finding ledger](../finding-ledger.md), and one identity cannot hold the authorizer role and
either ledger role. The registries are separate, as lifecycle-receipt readiness and cleanup
registries are in [ADR-0003](0003-authenticated-lifecycle-receipts.md). The reason is blast
radius: a key that can accept a risk must not be able to mint permission to load a target,
and the reverse.

**3. Request, approval, issuance.** Three steps, each its own typed document.

1. A *request* names the fields above except the ids and signature. Its digest is
   `request_digest`.
2. An *approval* is signed by an approver identity over the request digest. The approver
   must differ from the requester (`approval_mode: separate`).
3. *Issuance* is a pure function that takes the request, the approval, the issuer's trusted
   registry, a signer (decision 8) and the time, checks the approval, and signs the record. It
   reads no file, opens no socket and reads no clock, like the finding ledger library.

For a single-operator lab, a policy flag in the issuer's configuration permits the requester
to approve their own request. The record then says `approval_mode: self`. This is allowed
and visible, never silent. A verifier refuses `self` unless its operator configuration
accepts it, and the Interplay manifest reports the mode. It is the weakest mode, and the
documentation says it only shows that someone chose to run, not that anyone else agreed.

In `self` mode there is no separate approval signature. A second signature would need a
second key and a second prompt from the same person, which adds ceremony and no assurance.
The approval is the operator's attended issuance (decision 8): the request digest is signed
into the record, `approval_mode: self` says what happened, and the passphrase prompt is the
act of approving. `separate` mode keeps the signed approval from a distinct approver identity.

**4. Issuance limits.** The issuer refuses a request when: the origin is not canonical, the
window is longer than 3600 seconds, starts more than 24 hours ahead or more than 5 minutes
before `issued_at`, any ceiling is above
the gate's own ceiling table, the purpose is unknown, or the requester or approver is not in
its registry. The gate's ceiling table starts at the values William set for Interplay on
2026-12-03 (4 concurrent, 8 requests per second, 100 requests per run). Interplay enforces
the same numbers in its own code, so neither side depends on the other being correct.
Raising a ceiling is a reviewed change in both repositories.

**5. Issuance is recorded in an authorization ledger.** The finding ledger is keyed on a
finding, and a run authorization has none, so this is a second ledger with the same design:
signed, append-only events, each carrying the previous event's digest and a sequence number,
time never running backwards, and a `LedgerError` with allowlisted reasons that never echo
content. Events:

| Event | Meaning |
| --- | --- |
| `issued` | The record's digest, `authorization_id`, `run_id`, origin and window. Written by the issuer in the same step as issuance. |
| `run-reported` | Recorded by a recorder identity after the run. Optional. It carries `authorization_id`, `run_id`, the digest of the Interplay run manifest (not the manifest), the stop reason, requests sent, and start and finish times. At most one per authorization, and never before `issued`. It lets a reader tie a run's outcome to its authorization and see issued records that were never reported. It is an audit aid, not proof: Interplay runs under the operator, so a manifest can be left out or edited, and a missing event does not show that no run happened. Version 1 defines the event type and its test vectors. No writer is built. |

The ledger is a library over data. It never holds a private key, reads no clock and applies
nothing. It records no finding events and is never an input to `evaluate()`. Truncation is not
detectable from the chain alone, as with the finding ledger, so the head digest should be
published elsewhere if that matters.

**6. No revocation in version 1.** Interplay verifies offline and cannot consult a list at run
time, and a revocation nobody can enforce misleads. The bound on a bad record is its window
(at most one hour) and the in-run stop. If a key is compromised, remove its pin from the
verifier configuration, which stops all records from it. Revocation can be added later with a
signed list that the verifier is given, as a separate decision.

**7. Verification is by pinned key, offline, with shared test vectors.** A verifier is given a
map of `key_id` to Ed25519 public key. It checks size, schema, signature domain, signature,
that `key_id` is pinned for the authorizer role, `issued_at` not in the future, the window
(`not_before` inclusive, `not_after` exclusive, no clock skew grace), `purpose`, `origin`
against the target, `run_id` against the run, and `ceilings` against the run's envelope, in
that order, and fails with a fixed reason code. It never learns a key from the record.

Interplay must not import this repository, so the contract is a schema and a vector file.
This repository exports the JSON Schema to `schemas/authorizations/1.0/` and a set of signed
vectors, valid and invalid, produced with a throwaway key. Interplay copies them into its
tests with a recorded digest. A change to either side shows up as a vector failure, not as
drift found later.

**8. Key custody, signers and rotation.** The authorizer private key is used only when a
record is issued, and never where the run happens. It is not on a rig, in CI, in an Interplay
environment, in a pod, in the repository or in an image. Nothing in this repository stores a
production key, and no CI job or test creates one. The operator's own `init` command (decision
10) may generate one on the operator's machine, at a path the operator names, and prints only
the public part. Tests generate a throwaway key per test. Rotation is a new `key_id` pinned
alongside the old one, then the old pin removed.

Issuance takes a *signer*, not key bytes: an object with a `key_id` and a `sign(message)`
method. The record and the verifier do not change with the signer. The signer shipped first is
an encrypted Ed25519 key file (PKCS8, passphrase-protected). The issuer refuses it unless the
file is owned by the user, has owner-only permissions, is not a symlink and is not inside a git
work tree, and it reads the passphrase only from an interactive terminal, never from an
environment variable or an argument. With this signer the issue command refuses to run without
a terminal, so a script or an agent cannot issue a record unattended. Another signer sets its
own rule for what makes issuance attended, and none may lower the approval requirement of
decision 3: a human approver's signed approval is what an unattended issuer still needs. A
signer backed by a remote service that signs without releasing the key (a Vault transit key, a
cloud key service, a hardware key) can be added without changing the record, when a provider
with Ed25519 support is chosen. Each is its own decision and its own test, and none is built
now.

**9. Running in a Kubernetes pod.** The run may happen in a pod, a Job or a lab rig. Issuance
happens outside it, and the pod receives only data:

- the signed record, mounted read-only as a file (it names an origin and a run, and is not a
  secret, but a ConfigMap or a Secret both work);
- the pinned authorizer public keys, mounted read-only from a different object than the record;
- the `run_id` the record is bound to, passed by the run's own configuration;
- the target origin, which Interplay compares with the record.

The pod holds no private key, needs no extra privilege (a restricted security context is
enough) and makes only the outbound requests the run needs. Deleting the pod sends SIGTERM,
which Interplay turns into the in-run stop. A NetworkPolicy that allows egress only to the
named origin is a second, independent bound and is recommended in the deployment note.

The pin is the trust anchor. Whoever can edit the pin object in the run's namespace can
replace it, so the pin object needs its own RBAC, or is built into the image the cluster
admin controls. The record does not defend against a cluster admin, and the documentation
must say so. Issuing from inside the cluster is not ruled out, but it needs a remote signer
(above) and a human approver outside the pod. An in-cluster issuer that approves its own
requests would be `approval_mode: self`, which the verifier refuses unless configured.

**10. The operator flow is two commands and one prompt.** Holding the key must not make a run
harder to start than the risk justifies, so the command line does the ceremony.

- `init`, once. Generates the key pair, writes the encrypted private file with the checks of
  decision 8, registers the operator in the issuer's configuration with `self` approval on,
  and prints the pin: the `key_id` and public key, as a ready-to-apply ConfigMap snippet and as
  a pins file. Refuses to overwrite an existing key.
- `issue`, once per run. Needs only the origin and the `run_id`. Defaults: purpose `load`,
  the gate's ceiling table values, identity `default`, a 30-minute window that starts 30
  seconds before issuance (so a pod whose clock runs a little behind does not refuse the
  record, and still inside the 5-minute limit of decision 4), and the operator as requester and
  approver. Every default can be overridden but never above the limits. It asks for the
  passphrase once, signs, appends the `issued` event, writes the record to a file, and prints
  the exact mount snippet for a pod and the flags for a local run.
- `check`, optional. Verifies a record against a pins file, an origin and a run id with the
  same reason codes the verifier uses, so a bad record is found before the run starts.

The prompt is the only attended step. There is no second approval, no request file to write
and no ledger command to run. Nothing here lowers a limit: the window, the origin, the
ceilings and the key checks are the same as in `separate` mode.

## Alternatives considered

| Alternative | Why not |
| --- | --- |
| Reuse the ledger approver key | A key that can accept a risk could then permit load on a target. Roles stay separate. |
| An online issuing service | Adds a network surface and keeps the key online. A library function and a person at a prompt do the job for now. |
| Interplay issues its own records | Decided against in Interplay ADR-0001: the tool being constrained must not mint its own permission. |
| Operator signs with an existing SSH or GPG key | Possible later behind a signer interface. It would add key formats and trust stores the verifier does not have. Ed25519 with a pinned key is the smaller thing to get right. |
| No ledger, only a signed file | Nothing to join a later detection observation to, and no audit of what was issued. |
| Revocation list in version 1 | Cannot be enforced offline. See decision 6. |

## Consequences

An operator can no longer start machine-speed traffic from Interplay without a record that a
named approver signed off, bound to one origin, one run and a short window, and the gate has
an audit chain of what it issued. The cost is a second ledger, a new key role to manage, a
shared vector file that both repositories must keep in step, and a ceremony that a solo
operator will find heavy (`self` mode softens it without hiding it).

The record proves little about the world. It cannot show that the target's owner agreed. It
cannot stop a person who has the authorizer key, or a person who edits Interplay's code. It
narrows accident and drift, not intent.

## Work not done

| Job | Size |
| --- | --- |
| Models: request, approval, record, ceilings table, reason codes | S |
| Issuance function and registry (roles exclusive across ledger and authorizer) | M |
| Signer interface and the encrypted-file signer, with its file and terminal checks | S |
| Deployment note for a pod or Job: what to mount, pin RBAC, NetworkPolicy, SIGTERM stop | S |
| A remote signer (Vault transit, cloud key service, hardware key) | S each, when a provider is chosen |
| Authorization ledger (events, chain, `LedgerError` reasons) | M |
| Schema export to `schemas/authorizations/1.0/` and signed vectors, with a digest | S |
| Documentation: issuing, key custody, `self` mode, what a record does not prove | S |
| Command line: `init`, `issue`, `check` (decision 10), plus a `separate`-mode request and approve pair | M, after the library |
| Adopting the record for `adversary-lab` (ADR-0008) | S, when ADR-0008 is accepted |
| `detection` track join on `authorization_id` | M, later, own decision |

## Verification plan

- Every refusal has a test: wrong domain, bad signature, unknown or unpinned `key_id`, a
  key pinned for another role, an identity holding two roles, window too long, window not yet
  open, window closed at the exact `not_after`, `issued_at` in the future, origin differing
  in scheme, host or port, a path or userinfo in the origin, ceiling above the table, unknown
  purpose, oversize record, undeclared field.
- Approval: the approver equals the requester without `self` configured, an approval over a
  different request digest, an approval from an unknown identity.
- Ledger: edit, remove, reorder, repeat, time going backwards, an `issued` event that
  disagrees with the record, a duplicate `authorization_id`.
- Mutation checks on the signature check, the window comparison, the origin comparison, the
  ceiling comparison and the role exclusivity, so a weakened check fails a test.
- The vector file verifies with this repository's verifier, and a copy verifies in
  Interplay's tests.
- Signer: a file with loose permissions, a wrong owner, a symlink, a path inside a git work
  tree, a wrong passphrase, and no terminal are each refused. Issuance with a stub signer that
  holds no key bytes produces a record the verifier accepts.
- Pod shape: the verifier works from read-only files and a `run_id` alone, with no network and
  no writable path. A scan fails the build if a private-key block appears in the Interplay
  image, its tests (other than generated throwaway keys) or its example manifests.
- Flow: `issue` with defaults produces a record the verifier accepts. A pod clock 20 seconds
  behind still passes, one 5 minutes behind is refused. A default never exceeds a limit. `init`
  refuses to overwrite a key, and its output contains no private key bytes. `issue` without a
  terminal is refused with the file signer.
- `run-reported`: a second event for one authorization, one before `issued`, and a digest
  that is not 64 hex characters are each refused.

## Decisions on the questions raised in review (2026-12-03)

1. **Where the authorizer key lives.** Decided with a constraint from William: the run may be
   a pod in Kubernetes. The key therefore never goes to the run (decisions 8 and 9). The first
   signer is an encrypted key file used from an interactive terminal on the issuing machine.
   Issuance takes a signer, so a remote signer can be added later without changing the record.
2. **`self` approval.** Off by default and enabled only in the issuer's configuration. William
   is the only operator, so it will be on in practice, which is why the mode is signed into
   the record and shown in the run manifest.
3. **`run-reported`.** The event type is defined in version 1 (decision 5). The writer is built
   when the `detection` track exists.
4. **Holding a key.** Asked why the operator should keep a key at all, William decided to keep
   it and make it effortless. Decision 10 is the result: `init` once, `issue` per run with one
   passphrase prompt, `self` approval without a second signature.

## Open questions

None at this time. The remote signer provider is chosen only when one is needed.
