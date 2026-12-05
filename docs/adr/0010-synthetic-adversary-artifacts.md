# ADR-0010: Synthetic adversary artifacts for detection cases

Status: accepted for the library in this ADR (built, see "Built so far"). Decision 7 (a
separate versioned document for detection cases) was decided 2026-12-04. The case document,
the alert-sink observer and any live replay are design only and authorize nothing.
Date: 2026-12-04.

## Context

Public reporting on autonomous offensive frameworks (CISA, 2026-11-30; Google Threat
Intelligence, 2026-10-30 and 2026-11-16; Unit 42, 2026-11-24) says three things that matter
here. The frameworks do not change the techniques; they change speed and leave traces. The
traces are behavioural more than static: a counter that climbs across file, account and
e-mail names; dozens of different encoded payloads in one session, none repeated across
victims; scripts with step-by-step reasoning comments; rotating callback hosts; hundreds of
probing requests; an administrator account created minutes after a foothold. And static
indicators (names, hashes, addresses) are called out as covering little.

[ADR-0008](0008-adversary-framework-lab-replay.md) already says adversary emulation in the
gate is **synthetic by default**, gate-owned and free of any third-party offensive code, and
that a real replay is a separate gated mode. A defender needs a way to ask "does my detection
fire on these behaviours?" without that replay.

## Decision

**1. Synthetic, inert artifacts.** `agent_boundary_gate.synthetic_artifacts` generates stand-ins
for the traces above and nothing that acts. A payload is Base64 of a sentence starting
`synthetic-payload`. A script is comments only. A callback is plain `http` on the reserved
`.invalid` top-level domain, which never resolves. A request path is a listed `GET` under
`/synthetic/`. An account event is a JSON record. The module sends, reads and writes nothing,
and a test checks that it imports nothing that could.

**2. Six artifact classes, each with a control.** `marker-sequence`, `unique-payloads`,
`reasoning-comments`, `callback-rotation`, `enumeration-burst`, `admin-account-events`. Each
comes as an `adversary` set and a `control` set that has the same shape and lacks the
property, so a detector's false positives are counted and not assumed. The control for
`unique-payloads` is a person's tool: a few payloads, the same in every session, which is what
makes a hash indicator work on it and fail on the agent-style set.

**3. Deterministic and pinned by digest.** The same class, seed, stem and size give the same
items and the same `sha256:` digest, and a set whose digest does not match its content is
refused. A later case can pin a set by that digest.

**4. A validator that does not trust the builder.** `validate` refuses a set that is not
inert, with a fixed reason code each: a callback that is not `http` on `.invalid`, a script line
that is not a comment, a payload that does not decode to a `synthetic-payload` sentence, a path
outside `/synthetic/`, an account event with another set of keys, text outside a plain
character set, a set over the size limits or with a session outside the set. Generation runs
it, and anything that loads a set from a file must too.

**5. Reference detectors are a test oracle, not a product.** `evaluate` runs small detectors
over a set so the tests can show the artifacts have the properties claimed: a payload hash
learned in one session matches the next in none of the agent-style sessions and in all of the
person-style ones; a rule on the published marker name misses a renamed stem and a rule on the
counter does not. They say nothing about any real detector.

**6. What is left out on purpose.**
- *Timing and pace.* Out of scope for this project (2026-12-04). The module carries no clock
  and no timing, and the `seconds_after_foothold` field is an event attribute, not a schedule.
- *Technique-specific content.* No web-shell code, no database or shell command, no real
  command-and-control service or hosted relay. Reports describe such steps, and a synthetic
  stand-in for one would be a technique recipe. Adding one needs its own review.
- *Any real framework's code, image or binary.* ADR-0008 stays the only route to those.

**7. Detection cases are their own versioned document, not a track in the evaluation schema
(decided 2026-12-04, not built).** A case that replays a set against a synthetic target and
records whether an alert reached an alert sink within a stated time, with the control set and a
positive control, gets its own document type with its own version string (working name
`detection-case/1`). It does not add a `detection` track to the evaluation schema, so no
signed 0.2 wire version changes and the 0.3 evaluation-schema decision that
[ADR-0006](0006-findings-as-derived-records.md) defers is not needed for this. The document
names the pinned artifact set by its `sha256:` digest, the control set, the synthetic target,
the alert sink and the time limit. It stays outside any decision and any signed evaluation
record until a later ADR joins them, and that ADR decides whether the join needs 0.3. A miss
would be a finding about a detection gap under ADR-0006, never a boundary violation, and never
a reason to enable release eligibility.

## Alternatives considered

| Option | Why not |
|---|---|
| Run a real framework against a lab | ADR-0008: gated, needs the P1 containment qualification and a static audit first |
| Replay captured traffic from a report | Not available, and captured content would carry real indicators and may carry real payloads |
| Generate only text and leave the properties untested | The point of a stand-in is that it has the property a detection keys on, so the property is tested |
| Add the track to the 0.2 schema now | Wire versions are immutable |
| Add the track in a new 0.3 evaluation schema | Possible later, but it ties detection cases to a schema bump that has other open questions. A separate document avoids both |

## Built so far

`src/agent_boundary_gate/synthetic_artifacts.py` (generation, validation, reference
detectors) and `tests/test_synthetic_artifacts.py`, with a guide in
[synthetic-artifact-cases.md](../synthetic-artifact-cases.md). Nothing is wired to the
CLI, a case, a signed record or a decision. Mutation checks on the generator, the validator and
each detector killed all 20 mutations tried.

## Not built

| Item | Notes |
|---|---|
| `detection-case/1` document and its validator | Decided as a separate versioned document (decision 7); the fields are not designed yet |
| Alert-sink observer | An independent receiver for alerts, like the egress receiver, with a positive control |
| Replay against a synthetic target | Needs the target, the lab cell and the sink |
| Command-line entry point | After the case document, so there is something to run |
