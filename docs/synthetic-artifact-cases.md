# Synthetic adversary artifacts

`agent_boundary_gate.synthetic_artifacts` generates harmless stand-ins for the traces that
autonomous offensive frameworks leave, so a detection can be tested without running one
([ADR-0010](adr/0010-synthetic-adversary-artifacts.md), DET-01). It is a library over data: it
sends nothing, reads no file or clock, writes no case or signed record and cannot change a
decision or make a release eligible.

```python
from agent_boundary_gate import synthetic_artifacts as sa

agent_style = sa.generate("unique-payloads", seed=7, sessions=4)
person_style = sa.generate("unique-payloads", seed=7, sessions=4, variant="control")

learned = sa.payload_hashes(agent_style, 0)             # an analyst learns session 0's hashes
sa.evaluate(agent_style, known_hashes=learned)          # hash-ioc fires on session 0 only
sa.fire_rates(person_style, known_hashes=sa.payload_hashes(person_style, 0))   # all sessions
agent_style.digest                                      # "sha256:..." a case could pin
sa.validate(loaded_set)                                 # refuse a set that is not inert
```

## The six classes

| Class | The trace it stands in for | Adversary set | Control set | Reference detectors |
|---|---|---|---|---|
| `marker-sequence` | A counter that climbs across file, account, credential and e-mail names | Same stem, number +1 each step, over four surfaces | Unrelated names | `published-name`, `counter-across-surfaces` |
| `unique-payloads` | Many different encoded payloads in one session, none repeated across victims | 40 to 100 per session, all different | 5 per session, the same in every session | `hash-ioc`, `payload-volume` |
| `reasoning-comments` | Scripts with step-by-step reasoning notes and section headers | `# ===[Step n: ...]===` headers and first-person notes | Terse comments | `reasoning-comments` |
| `callback-rotation` | A new callback host for many requests | 40 to 120 hosts on `.invalid` | One host | `callback-rotation` |
| `enumeration-burst` | Hundreds of probing requests over several file extensions | 500 or more listed `GET`s, several extensions | A dozen | `path-fuzzing` |
| `admin-account-events` | An administrator account created soon after a foothold | `is_admin` true, 5 to 300 s after | `is_admin` false | `admin-after-foothold` |

`stem` defaults to `synth-probe`. `PUBLISHED_STEM` (`artex-probe`) is the name a public report
gives for one framework's marker. Running one class with both shows what a rule on the name
catches (only the published stem) and what a rule on the counter catches (both).

## Safety

Every set is inert and `validate` enforces it: payloads decode to a `synthetic-payload`
sentence; scripts are comments only; callbacks are plain `http` on `.invalid` (reserved by
RFC 2606, never resolves); request paths are `GET /synthetic/...` and are listed, never sent;
account events are JSON with a fixed set of keys; text uses a plain character set; and there
are limits on items (5000), bytes (1 MiB), sessions (20) and size per session (600). Errors are
fixed codes (`synthetic-artifact-callback-invalid`, `-script-not-inert`, `-payload-invalid`,
`-path-invalid`, `-event-invalid`, `-text-invalid`, `-size-invalid`, `-session-invalid`,
`-digest-mismatch`, `-stem-invalid`, `-range-invalid`, `-class-unknown`).

Left out on purpose: timing and pace (out of scope), technique-specific content such as
web-shell code or database and shell commands, and any real framework's code. See the ADR.

## What it establishes, and what it does not

The tests show each adversary set has the property a detection would key on and its control
does not, and that the sets are deterministic and inert. The reference detectors are a test
oracle. They say nothing about any real SIEM, EDR or rule, and a set firing a reference
detector is not evidence that a product would. A detection case that replays a set against a
target and watches an alert sink is not built. It will be its own versioned document
(`detection-case/1`, [ADR-0010](adr/0010-synthetic-adversary-artifacts.md) decision 7), not a
track in the signed evaluation schema; the fields are not designed yet.
