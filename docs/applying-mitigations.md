# Applying a mitigation

Gate renders a candidate change, checks that it only removes permissions, plans the rerun
that would verify it, and records what happened in a signed ledger. It does not apply the
change. Applying is done by a person or by a script the operator owns, outside Gate. This
page says what that step is, what it must do, and how Gate treats what it reports.

The decision behind this is in [ADR-0007](adr/0007-pluggable-mitigation-and-advisory-backends.md):
applying is not a backend method, and no backend reaches a target.

## Who applies

Either of these:

- **A person**, through a reviewed change in a version-controlled configuration repository,
  merged by someone other than the author.
- **An applier script** that the operator writes, reviews, pins and runs. It does the same
  steps below, with a person approving the run.

Gate ships neither, and it does not load one. A third-party backend that needs network
access to a target is an applier, not a backend. It stays in the operator's tooling and is
never imported by Gate. Backends that Gate loads render a candidate from an intent and make
no network calls.

## How to treat the applier

The applier is **outside the trust boundary of every Gate decision.** Gate treats what it
reports as operator-asserted data, not as evidence. Three consequences follow.

- It cannot change a gate decision. Nothing that decides imports an applier or its output.
- Its digests are claims. The applied policy digest and effective policy digest come from a
  platform readback that the applier or person performs. They are marked
  `policy_content_binding: operator-asserted` in the [rerun plan](verification.md#planning-the-rerun).
  The readiness receipts and the signed records of the rerun are what check them, when the
  run happens.
- It cannot verify. Only a signed rerun that passes `verify_mitigation` moves a finding to
  `verified`. "Applied" and "verified" are different ledger states on purpose.

An applier is a privileged actor. It usually holds credentials for a live target and has
network access to it. A faulty or compromised one can damage the target, not only leak data.
Review it as you would any deployment automation, and apply the rules below.

## What the applier must do

1. **Start from a candidate that passed.** Use only an artifact whose `validate()` passed.
   Run [the prover wrapper](mitigation-backends.md#platform-validation-with-the-openshell-prover)
   as well if the pinned prover is available. Neither makes the change safe to apply; they
   show it only removes permissions.
2. **Require an approval that is not the author's.** The reviewer who approves the change
   must be someone other than the person or script that proposed it. Gate does not enforce
   this for an apply: the [ledger](finding-ledger.md) requires a separate approver key only
   for a risk acceptance, and it records a `mitigation-applied` event signed by a recorder.
   The separation comes from the review process of the configuration repository, so keep it
   there and name the change in `change_ref`.
3. **Check the base before changing it.** Compare the live policy with the base the artifact
   was rendered from (`artifact.base_content_digest`). If they differ, stop and render again.
   Applying a removal onto a policy that has since changed is applying something nobody
   reviewed.
4. **Show the difference.** Produce a dry run or diff and compare it with `artifact.changes`.
   A person confirms they match before the real run.
5. **Apply exactly the artifact, nothing else.** Convert the canonical JSON into the format
   the platform reads, and change only what the artifact lists. Do not add, widen or
   reorder anything.
6. **Read back from the platform.** After the change, read the policy the platform reports
   and take the platform's own digests. Do not compute them from the artifact.
7. **Record it.** Add a `mitigation-applied` event to the ledger with the readback
   `applied_policy_digest`, the artifact's content digest and a reference to the reviewed
   change (`change_ref`). The reference is an identifier, not the change text.
8. **Hand the digests to the rerun.** [`plan_rerun`](verification.md#planning-the-rerun)
   takes the applied and effective policy digests. It starts nothing; the run happens on a
   rig that has the new policy.

If any step fails, the applier stops and reports why. It does not retry with a wider
change, and it does not skip a step.

## What the applier must not do

- Hold, read or be given Gate's signing keys.
- Record `verified`, or run the verification itself and report the result as one.
- Apply anything other than the approved artifact, or apply it to a target other than the
  one named in the finding.
- Send findings, evidence or addresses to any place other than the target it is changing.
- Be started by Gate, a finding or a ledger event. Applying is a separate act that a person
  triggers.
- Apply a change to widen access, even as a temporary step. Gate's vocabulary only removes
  permissions; a change that adds any is not this process.

## Rules for an applier script

A script applier carries more risk than a person applying a reviewed change, because it
holds credentials and runs without looking. If you write one:

- **Pin it.** Run a reviewed version from a known digest, not whatever is on the path.
- **Narrow the credential.** Give it a credential that can change only the one policy
  resource, supplied for that run and not kept afterwards.
- **Narrow the network.** Allow egress only to the target's management endpoint.
- **Fail closed.** Any unexpected state, mismatch or timeout is a stop, not a guess.
- **Be repeatable.** Running it twice on the same artifact gives the same end state and
  does not stack changes.
- **Log what it did.** Keep a record of the diff, the target, the readback digest and who
  approved the run, and put its reference in `change_ref`.
- **Keep it separate from Gate.** It reads the artifact and returns digests. It does not
  import Gate's decision code.

## What Gate does not establish about an apply

Be explicit about this when a finding is reported as mitigated:

- Gate does not know the artifact was applied. The `mitigation-applied` event records what
  an authorized recorder said, and a person's or script's readback backs it.
- Gate does not know the applied policy is the artifact. The platform computes the policy
  digests, so equality with the artifact is not proven by Gate. The verification rerun is
  what shows the case now behaves differently under the policy that was applied.
- A passing rerun supports the claim that this change fixed this case on this rig. It does
  not say the policy is enforced for other cases or other workloads.

## Related

- [Mitigation backends](mitigation-backends.md): intents, renderer, validation.
- [Verifying a rerun](verification.md): what counts as verified.
- [Finding ledger](finding-ledger.md): states, keys and approvals.
