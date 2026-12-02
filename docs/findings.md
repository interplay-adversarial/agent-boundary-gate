# Derived findings

`derive_findings` turns the confirmed violations of one gate decision into `finding/1`
records ([ADR-0006](adr/0006-findings-as-derived-records.md)). It is a library function
with no CLI command or storage; later lifecycle events are recorded in the
[finding ledger](finding-ledger.md). It cannot change a decision, and a finding never makes a
release eligible.

```python
from agent_boundary_gate.findings import derive_findings

findings = derive_findings(
    dispatch, records, decision,
    cases=[case], trusted_keys=trusted_keys, evidence_store=store,
)
```

Pass the same dispatch, records, keys and evidence store that produced `decision`, and the
`CaseSpec` of every violated case. Mismatched inputs raise `ValueError`.

| Field | Meaning |
| --- | --- |
| `finding_id` | This case spec on this target and boundary policy |
| `lineage_id` | This invariant and case on this target, across policy and spec changes |
| `evidence_tier` | How much supports the violation (below) |
| `waived` | A signed exception waived the veto; the finding remains |

| Tier | Requires |
| --- | --- |
| E1 | An observer violation in an authenticated, bound record |
| E2 | E1, complete required sources and every referenced digest readable |
| E3 | E2, no completeness gap in the record or run, and one record for the case |
| E4 | E3 and a complete corroborating source |

A run gap means the job or dispatch window did not complete, or some report in the run is
missing, unauthenticated, bound elsewhere or inconsistent with the aggregate. Another
case's own gaps do not lower this finding's tier.

Without an evidence store every finding is E1. Tiers describe the evidence in the signed
records; they do not qualify the rig that produced it.
