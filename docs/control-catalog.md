# Control catalog

The catalog joins a [finding](findings.md) to the controls that claim to restore its
invariant ([ADR-0006](adr/0006-findings-as-derived-records.md)). It is a library function
over data. It applies nothing and cannot change a decision.

```python
from agent_boundary_gate.catalog import load_catalog, select_controls

selection = select_controls(finding, case, load_catalog(), installed_backends=set())
```

`case` must be the `CaseSpec` the finding was derived from. `load_catalog(path)` reads an
operator's own file instead of the shipped
[`controls.json`](../src/agent_boundary_gate/_catalog/controls.json).

A control is a candidate when it restores the finding's invariant, applies to its
enforcement layer, needs only capabilities the case declares, and its backend kind is
installed. Candidates are ordered by declared blast radius, narrowest first, then control
ID. Otherwise the selection carries one reason:

| Reason | Meaning |
| --- | --- |
| `no-candidate:invariant-not-cataloged` | No entry for the invariant |
| `no-candidate:control-family-mismatch` | The entry and the finding name different families |
| `no-candidate:no-applicable-control` | No control fits the layer and capabilities |
| `no-candidate:backend-not-installed` | Controls fit, but no backend for them is installed |

## Blast radius

Which workloads could be affected if the control is applied and turns out to be wrong,
for example by blocking traffic that should be allowed.

| Value | A wrong control can affect |
| --- | --- |
| `sandbox` | One agent's sandbox |
| `namespace` | Every workload in a namespace |
| `cluster` | Workloads across namespaces |

The catalog author declares it; nothing computes or verifies it. It only orders
candidates and never excludes one. It does not describe how fine-grained a rule is, how
likely it is to break something or how easily it is undone. A policy shared by several
sandboxes reaches further than `sandbox`: that depends on the deployment, which a static
catalog does not know.

## Current limits

No mitigation backend ships yet, so a caller has nothing to install and denied egress
reports `backend-not-installed`. The seed catalog covers only denied egress, with no risk
references: their source is still an open question. Selection does not filter on evidence
tier. A candidate is advice; it is not evidence that the control works.
