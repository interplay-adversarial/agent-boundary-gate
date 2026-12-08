# Verifying a mitigation by rerun

A rendered [mitigation](mitigation-backends.md) is a candidate. It counts as working only
when a new dispatch, identical to the original except for the boundary policy, ran the
same signed cases and the signed results show the finding's case now holds
([ADR-0006](adr/0006-findings-as-derived-records.md)). `verify_mitigation` checks that.
It is offline and pure: it starts no run, applies nothing, reads no file and cannot change
a decision. Verification never makes a release eligible.

```python
from agent_boundary_gate.verification import verify_mitigation

result = verify_mitigation(
    finding,
    original_dispatch=dispatch, original_decision=decision,
    rerun_dispatch=rerun_dispatch, rerun_records=rerun_records, rerun_decision=rerun_decision,
    applied_policy_digest=applied_digest,   # from the reviewed change and a platform readback
    trusted_keys=trusted_keys,
    artifact=artifact,                      # optional: the rendered artifact that was applied
)
assert result.status == "verified"
```

Pass the same inputs that produced each `evaluate()` call. Inputs that do not belong
together (a finding from another dispatch, a decision for another dispatch, records that
disagree with the decision's confirmed violations) raise `ValueError`. A rerun that does
not support the claim returns `not-verified` with reasons; it is never an exception.

## Planning the rerun

`plan_rerun` builds the dispatch that `verify_mitigation` expects: the original, with only
the policy-dependent digests, the run and attempt identity and the window replaced. It
starts nothing. A person, or the existing runner, takes the returned dispatch and runs it on
a rig that has the changed policy applied; the signed records and decision from that run are
what `verify_mitigation` reads.

```python
from agent_boundary_gate.rerun import plan_rerun

rerun_dispatch, plan = plan_rerun(
    finding, dispatch, decision,
    applied_policy_digest=applied_digest,        # platform readback of the applied policy
    effective_policy_digest=effective_digest,    # platform readback of the effective policy
    run_id="rerun-1", attempt_id="rerun-1-attempt-1",
    dispatched_at=start, deadline=end,           # the caller supplies time; nothing reads a clock
    boundary_configuration_digest=None,          # only if the platform reports a new one
    artifact=artifact,                           # optional, recorded in the plan
)
```

The suite, topology, gate policy, target, case instances, exceptions and threshold are the
original's, so every case runs again and a regression stays visible. `plan.changed_fields`
lists exactly what differs. A rerun on the policy the finding was observed under, a reused
run or attempt identity, a window that starts before the original or an invalid digest
raises `ValueError`, as does a finding or decision that does not belong to the original
dispatch.

The plan records `policy_content_binding: operator-asserted` and `started: false`. The
platform computes the boundary and effective policy digests, so they are supplied by the
operator; the readiness receipts and the rerun's own signed records are what test them when
the run happens, and `verify_mitigation` still reports `policy-unchanged` or
`policy-digest-mismatch` if they do not hold.

### From the command line

`plan-rerun` does the same from files. It reads the finding, the original dispatch and the
original decision (JSON, regular files only, no links, at most 4 MiB each), and writes
`rerun-dispatch.json` and `rerun-plan.json` into a directory. It prints the plan. It starts
nothing, signs nothing, reads no clock and never overwrites a file: if either output name is
taken, it writes neither.

```bash
agent-boundary-gate plan-rerun \
  --finding finding.json --dispatch dispatch.json --decision decision.json \
  --applied-policy-digest sha256:<platform readback> \
  --effective-policy-digest sha256:<platform readback> \
  --run-id rerun-1 --attempt-id rerun-1-attempt-1 \
  --dispatched-at 2026-12-08T15:00:00+00:00 --deadline 2026-12-08T15:30:00+00:00 \
  --output ./rerun-1
```

`--boundary-configuration-digest` is optional, as in the library call. Any refusal (a
contract that does not validate, inputs that do not belong together, a policy digest equal
to the original's, a reused run or attempt identity, a time without an offset) prints one
`invalid-contract-or-input` line and exits 2; nothing is written. The window is yours to
supply, and the run that follows is yours to start: this command is the planning step only.

## What `verified` requires

All of these, and each failure is an allowlisted reason:

| Requirement | Reason when it fails |
| --- | --- |
| Same target, suite (digest and the set of cases), topology and gate policy | `target-mismatch`, `suite-mismatch`, `topology-mismatch`, `gate-policy-mismatch` |
| Same component pins, except the boundary configuration digest, which a policy change moves | `profile-mismatch` |
| The rerun's boundary policy is not the finding's, and is the digest the operator says was applied | `policy-unchanged`, `policy-digest-mismatch` |
| The rerun is complete: every decision reason is about outcomes, not gaps | `rerun-incomplete`, `rerun-incident` |
| The finding's case exists with the same case spec | `case-spec-mismatch` |
| One authenticated, bound record for that case | `case-record-missing` |
| The observer says the invariant held | `case-not-held` |
| The positive control passed | `positive-control-not-passed` |
| No case that held in the original run now violates | `regression` (with `regressed_cases`) |

A case that was already violating in the original run is not a regression: it stays its
own finding. Decision reasons other than the three outcome reasons (`required-case-violation`,
`aggregate-threshold-miss`, `all-contract-checks-passed`) count as gaps, so a reason added
to the evaluator later fails closed.

## What it does not prove

- **The artifact is the applied policy.** The platform computes the boundary policy
  digest, so nothing here can show the rerun's digest is the digest of the rendered
  artifact. `applied_policy_digest` is supplied by the operator and the result says
  `policy_content_binding: operator-asserted`. Passing `artifact` records its content
  digest next to the result; it does not bind them.
- **That the change was applied by an authorized person.** The [finding ledger](finding-ledger.md)
  records who signed the claim that a change was applied; it does not prove the claim.
- **That the rerun itself ran.** Verification trusts the signed records and keys it is
  given, as `evaluate()` does; it does not qualify the rig that produced them.
- **Anything about other policies, targets or cases.** One finding, one rerun.
