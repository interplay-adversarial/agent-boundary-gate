# Finding ledger

`agent_boundary_gate.finding_ledger` records what happens to a [finding](findings.md) after
it is derived, as a chain of signed events
([ADR-0006](adr/0006-findings-as-derived-records.md), FIND-02). Findings stay immutable;
the ledger is a separate record. It is a library over data: it reads no file, opens no
socket, reads no clock and applies nothing. It is never an input to `evaluate()`, no
module that decides imports it, and it cannot make a release eligible.

```python
from agent_boundary_gate import finding_ledger as fl

book = fl.FindingLedger(recorder_keys={"rec-1": recorder_public}, approver_keys={"app-1": approver_public})
book.record(fl.confirmed(finding), finding.finding_id,
            signer_identity="rec-1", key=recorder_private, recorded_at=now)
book.record(fl.proposed(intent, artifact), finding.finding_id, ...)
book.record(fl.applied(applied_policy_digest, "change-42", artifact), finding.finding_id, ...)
book.record(fl.verified(verification), finding.finding_id, ...)
book.state(finding.finding_id, now)       # status, risk acceptance, reports, head digest
text = fl.dumps(book)                     # one JSON event per line; the caller stores it
book = fl.loads(text, recorder_keys=..., approver_keys=...)   # verifies the whole chain
```

The ledger never holds a private key. `record` signs with the key you pass and appends;
`append` takes an event someone else signed. Time is always an argument (`recorded_at`,
`now`).

## Events and order

| Event | Allowed after | Built from |
| --- | --- | --- |
| `confirmed` | nothing for this finding | a `Finding` (its digest, lineage and evidence tier) |
| `mitigation-proposed` | confirmed, proposed, applied | a `MitigationIntent` and the `RenderedArtifact` it produced |
| `mitigation-applied` | proposed | the applied policy digest, a reference to the reviewed change, optionally the artifact |
| `verified` | applied | a `Verification` whose status is `verified` |
| `regressed` | verified | the original finding and a different finding on the same lineage |
| `risk-accepted` | confirmed, proposed, applied | an expiry and a reference to the decision |
| `reported` | any known finding | a reference to the report or advisory |

`verified` is never written by hand: the constructor refuses a verification that did not
pass. An applied change that names an artifact must name one that was proposed for that
finding, and a verification must describe the applied policy digest (and artifact, if both
name one). `verified` and `reported` need evidence tier E3 or higher, recorded in the
`confirmed` event.

## What the chain gives you

- Each event is signed (Ed25519, its own signature domain) and carries the digest of the
  previous signed event and a sequence number. Editing, removing, reordering or repeating
  an event fails with an allowlisted `LedgerError` reason, and time cannot run backwards.
- Recorders sign every event except `risk-accepted`, which needs an approver key. An
  identity cannot be both. A recorder cannot accept a risk and an approver cannot confirm,
  apply or verify anything.
- A risk acceptance names the exact `finding_id`, so a policy change (which changes the
  `finding_id`) needs a new acceptance. It must expire within 90 days, cannot be stacked
  while active, and `state(finding_id, now)` reports `active` or `expired`. Expiry never
  deletes or changes the finding.
- A rejected event leaves the ledger as it was. Reasons never contain event content.

## What it does not do

- **Trust the recorder's facts.** The recorder key is the trust root. The ledger checks that
  the facts are consistent with each other and with earlier events. It does not re-derive
  the finding, re-run the verification or check that a change was applied; the digests it
  stores let a reader holding those objects confirm them. `applied_policy_digest` stays
  operator-asserted, as in [verification](verification.md).
- **Detect truncation.** Dropping the last events leaves a valid shorter chain. Publish or
  countersign `head_digest` somewhere else if that matters.
- **Store anything.** `dumps` and `loads` are text in and out, bounded to 100,000 events and
  16 KiB per line. Where the file lives, its permissions, retention and privacy are the
  caller's, and an event contains digests and references only, never policy or evidence.
- **Reuse the lifecycle receipt verifier.** [ADR-0003](adr/0003-authenticated-lifecycle-receipts.md)
  receipts are challenge-response proofs from a live broker with a 60-second life. A ledger
  is long-lived and offline, so it reuses only the signing approach (Ed25519 over canonical
  JSON) with a separate domain.
