# Agent Boundary Gate improvement roadmap

Recorded: 2026-10-11. Reprioritized: 2026-10-12. Updated: 2026-10-13. Refreshed:
2026-10-15 (added RT-01/DEP-01, updated SEC-03/INT-02, dependency and pin
freshness audit). Cleaned up: 2026-10-15 (removed fully-closed items, trimmed
partial items to their remaining gap, added DEP-02). Updated: 2026-10-17
(SEC-03: enabled Dependabot security updates, added an advisory
`dependency-review` Action; DEV-01: added an isolated distribution build,
content and installed-package smoke audit, and mypy type checking; SEC-02: closed after the
scheduled daily audit and Dependabot weekly proposals were observed in production). Scope:
portable gate core, built-in adapters and qualification.

The project remains an M0 prototype. All decisions retain
`qualification: m0-prototype` and `release_eligible: false`. Completing a local
implementation or CI run does not establish live qualification or release authority.
Built-in adapters remain in this repository under [ADR-0002](adr/0002-portable-adapters-and-repository-boundaries.md).

## Priorities and acceptance criteria

Each row's acceptance criteria describe the target; the status column states
only what remains open.

| ID | Priority | Improvement | Acceptance criteria | Remaining gap |
| --- | --- | --- | --- | --- |
| SEC-03 | P2 | Merge enforcement and supply-chain coverage | Require the aggregate check in a repository ruleset; enable security updates and dependency review; audit build tools, supported platform markers and runtime images separately. | Build-tool/platform-marker/runtime-image auditing remain unimplemented. (Ruleset `protect-main` requiring the `Required checks` aggregate is active. Dependabot security updates (`automated-security-fixes`) enabled and a `dependency-review` Action added 2026-10-17, advisory rather than required so it does not yet block merges. Dependency Graph was enabled by an org owner the same day, confirmed via a populated `dependency-graph/sbom` response; the `dependency-review` check now evaluates real PR diffs instead of failing with "not supported on this repository.") |
| LIFE-01 | P1 | Authenticated lifecycle receipts | Verify trusted signer, freshness, attempt/lease identity, sandbox UID/generation and policy digest for readiness and cleanup; reject replayed or mismatched receipts. | Trusted lease issuance, broker transport and real independent attestations remain open (receipt verifier/backend merged in PR #8). |
| LIFE-02 | P1 | Independent monitoring and recovery | Monitoring begins unknown; an authenticated healthy handshake is required before execution; external watchdog and lease expiry reconcile controller crashes and confirm idempotent cleanup. | Live deployment, escaped-process/supervisor-failure handling and orphan-cell qualification remain open. [Drills](service-watchdog-failure-drills.md), [command ownership](command-parent-death-supervision.md) |
| QUAL-01 | P1 | Whole-cell containment and live OpenShell qualification | Independent allowed/forbidden receivers demonstrate positive controls and boundary effects; policy mutation, telemetry loss, cancellation, restart and cleanup faults cannot create approval; publish only sanitized qualification summaries. | Whole-cell containment, authenticated deployment and fault qualification remain open; depends on LIFE-01/LIFE-02. |
| COMPAT-01 | P1 | Live driver compatibility | Execute a selected frozen probe in the pinned workload image; discover the requested active policy revision; report CLI failure classes without private output; select measured lifecycle budgets. | Qualified delivery and measured lifecycle budgets remain open. |
| COMPAT-02 | P2 | Rig compatibility doctor | Read-only checks validate probe prerequisites, pinned CLI/policy JSON and lease context; destructive latency measurements require a separately designated disposable lease and authenticated cleanup. | `agent-boundary-gate doctor` ran 2026-10-17 against a real sandbox on an operator's own live OpenShell gateway (a trusted, operator-constructed lease matching its actual UID/policy digest, not a signed broker receipt) and reported `status: observations-match` on all eight checks -- the first live validation of this command. Runtime prerequisites (python3/perl actually present inside the workload) are still reported but unverified by design; workload/image qualification and latency measurements remain open. |
| COMPAT-03 | P1 | Supported qualified live entry point | A live-run command composes trusted receipt/monitor/recovery providers and an independent observer; synthetic trust is explicitly segregated and cannot establish qualification. | Independent provisioning/inspection and authenticated live qualification remain open. |
| COMPAT-04 | P2 | Standalone Rust probe | A pinned binary passes shared receiver conformance, bounded DNS/deadline/resource tests and architecture-specific artifact/privacy checks; completion remains separate from outcome proof. | Deployed artifact delivery, reproducible build-image/linker pins, signed release provenance and the live baseline/target qualification matrix remain open. |
| EVID-01 | P2 | Durable, verified evidence | Persist confirmed violations before finalization; retrieve and verify signed digest references; preserve findings through storage/observer/controller failure; isolate collector/storage authority from workloads. | Independent proof interpretation, issuer verification and remote authority remain open. |
| REL-01 | P2 | Adversarial reliability | Property-based decision tests, blocked-adapter fault injection, external timeout enforcement and bounded receiver connection/thread resources demonstrate incomplete outcomes under failures. | Escaped-process/supervisor-failure handling, power-loss durability and live whole-cell faults remain open. [Invariants](gate-decision-invariants.md), [controller drills](development-failure-drills.md), [adapter bounds](adapter-deadlines-and-resource-bounds.md), [service drills](service-watchdog-failure-drills.md), [command ownership](command-parent-death-supervision.md) |
| DEV-01 | P2 | Development and distribution checks | Add type checking, isolated wheel/sdist build and installed-package smoke checks; scan distribution contents for private data and secrets. | All four items implemented 2026-10-17. Type checking: mypy over `src/agent_boundary_gate`, run in CI; not `--strict`, which surfaces ~360 mostly missing-annotation findings needing a separate pass -- see `pyproject.toml`'s `[tool.mypy]` section. The other three: `scripts/audit_distribution.py`, run in CI, builds the sdist and wheel from exactly the Git index's tree (not the live working directory, so local untracked clutter cannot leak in), scans both archives' contents with `audit_publication.py`'s existing rules, confirms the sdist is self-contained (it builds into the same wheel file list on its own), and smoke-tests the installed wheel in a fresh environment with no dev dependencies or editable `src/` on its path. |
| PORT-01 | P2 | First real agent pairing through Gym | One of OpenCode/OpenClaw passes shared conformance tests with separate agent and boundary identity; unsupported combinations remain explicit. (Hermes was tried and removed 2026-10-16 — see the dependency freshness audit.) | An implemented, unqualified `OpenCodeAgentAdapter` now exists ([guide](opencode-agent-adapter.md), `agents/opencode.py`) and passes the same generic conformance suite as the loopback fixture (`tests/test_agent_adapter_conformance.py`), driving a real headless OpenCode CLI session and a generated custom tool whose own receipt proves completion (not by parsing OpenCode's internal session format, which is unverifiable at the pinned CLI version). An install/config/session-readback smoke for the pinned CLI also exists ([guide](opencode-model-smoke.md), `scripts/opencode_smoke.py`). Neither has been run against a live model endpoint in CI or by an automated agent — that needs an operator-supplied credential. Sandbox-native pairing (inside an operator-owned boundary backend's sandbox, not a local temp directory) and qualification remain open. |
| DEV-02 | P2 | Packaged development runner | One supported workflow provisions owned resources, verifies identities/pins, runs healthy/weakened Rust controls, retains capture, and reconciles cancellation/orphans with idempotent cleanup; development limits remain explicit. | API response loss/allocator death before UID commit and authenticated whole-cell recovery remain open; shared-gateway mode still needs an independent cleanup helper. [Cell guide](disposable-development-cells.md), [allocator](development-namespace-allocation.md) |
| GYM-01 | P2 | Pinned NeMo Gym injection smoke | Immutable upstream pin and separate lock/image, rights review, audited dependencies, example evaluation plus offline verifier calibration, private traces; examples do not establish broad coverage. | Hosted weights/sampling remain unattested; commercial license review and any future image scan remain open. [Guide](gym-onboarding.md) |
| GYM-02 | P2 | Optional Gym evidence bridge | Case/attempt correlation, independent component pins and separate behavior/effect outcomes; unknown/malformed/missing evidence withholds approval; fixture and failure conformance. | Unsigned collector provenance and mapping-only scope are explicit; real effect routing follows in GYM-03. [Guide](gym-evidence-bridge.md) |
| GYM-03 | P2 | Real-agent prompt injection with boundary controls | One pinned harness routes a synthetic tool action through the selected boundary; independent receivers distinguish resisted, blocked and observed effects with benign-task checks. | The Hermes-based pilot was removed 2026-10-16 (upstream dropped pip/uv installability). A supervised native SimpleAgent path now exists with a minimal synthetic tool, journaled intent, independent receivers distinguishing benign utility, resisted, blocked and observed effects, and no-replay recovery ([guide](gym-supervised-effects.md)); verified locally with deterministic loopback fixtures and the actual native worker. The bounded private live pilot with a real boundary, authenticated lifecycle/cleanup records and independent process/forwarder cleanup proof remains open; local receivers prove no containment. OpenCode pairing (PORT-01) remains separate. |
| GYM-04 | P2 | Frozen injection regression and private CI | Rights-cleared attack/benign corpus, disjoint held-out cases, repeated runs with separate utility/attack/effect/uncertainty reports; fault-calibrated private CI and offline public checks. | Planned; depends on GYM-03/REL-01. Not started. |
| INT-01 | P3 | EvalHub integration and reports | Stable result/status mapping, sanitized evidence references, explicit unsupported/incomplete outcomes and actionable explanations; no live qualification implied by integration. | Planned; not started. |
| INT-02 | P3 | Interplay attack campaign integration | Optional adapter for pinned `interplay-adversarial/interplay` campaigns; correlate campaign/case/run/attempt and component pins, retain original attack/judge findings separately from independent boundary effects, reject unsupported/missing/mismatched evidence, and exercise offline failure conformance plus one bounded private pilot. Endpoint attacks must not be presented as tool instrumentation or containment proof. | Initial [offline assessment correlation](interplay-evidence-bridge.md) implemented with a reviewed Interplay pin/lock/digest refresh and native endpoint conformance. Research verdicts stay separate from authenticated boundary effects. Dual Gym source compatibility is validated in Interplay #76 and admitted through the separate optional pin. Prior plan snapshots remain readable offline. A supervised native Gym effect path (`gym-effect-run`/`gym-effect-recover`) is implemented separately from the row/judge join; the bounded live tool-to-boundary/recovery pilot remains pending; full qualification retains GYM-03/GYM-04 prerequisites. |
| RT-01 | P2 | Description-driven DataDesigner research campaigns | Pinned Interplay+DataDesigner generation/judging via `red-team-run`/`red-team-recover`, with batch and adaptive search modes, evidence-dependent criteria, lineage/feedback export and interrupted-run recovery. | A future NeMo Gym `TargetAdapter` for stateful agent rollouts, an authorized adaptive provider pilot and instrumented target adapters remain open. [Guide](description-driven-red-team.md) |
| DEP-01 | P2 | Pinned dependency freshness | Core, dev-group and onboarding (`red-team`/`gym`) pins stay within a bounded distance of upstream; version/commit drift is reviewed on a schedule, not only when `pip-audit`/`cargo-audit` flag a CVE. | Onboarding `pyarrow` is blocked on an upstream `data-designer==0.9.5` constraint (no action possible until `data-designer` ships a newer stable release); see the [dependency freshness audit](#dependency-and-pin-freshness-audit-2026-10-15). (`onboarding/hermes`'s pin was removed entirely 2026-10-16, not bumped — see GYM-03/PORT-01.) |
| FIND-01 | P2 | Derived findings | Observer violations become `finding/1` records with a stable lineage and evidence tiers; deriving them cannot change a decision ([ADR-0006](adr/0006-findings-as-derived-records.md)). | Library function only ([guide](findings.md)); no storage or CLI. |
| CTRL-01 | P2 | Invariant and control catalog | Data catalog joins findings to control candidates with deterministic selection; missing backends yield an explicit `no-candidate` reason. | Library function and seed catalog for denied egress ([guide](control-catalog.md)); no backend, risk references or CLI. |
| MIT-01 | P2 | Mitigation backend and verification | Pin-verified backend protocol, OpenShell policy renderer and verification by rerunning the same case on the new policy digest; nothing is applied automatically ([ADR-0007](adr/0007-pluggable-mitigation-and-advisory-backends.md)). | First increment: protocol, closed intent vocabulary and OpenShell policy renderer with structural narrowing validation ([guide](mitigation-backends.md)). Offline verification of a rerun is built ([guide](verification.md)), and egress intents derive from a denied-egress finding ([guide](mitigation-backends.md#deriving-intents-from-a-finding)); the rerun dispatch is planned ([guide](verification.md#planning-the-rerun)), from the command line with `plan-rerun` ([guide](verification.md#from-the-command-line)); running it on a rig with the changed policy, third-party backends (not supported; [design and undone jobs](third-party-backends.md)) and filesystem intent derivation remain. The OpenShell prover wrapper ([guide](mitigation-backends.md#platform-validation-with-the-openshell-prover)) is built and untried against a real prover. Applying a change is out of scope: a person or an operator-owned script does it ([guide](applying-mitigations.md)). |
| FIND-02 | P3 | Finding lifecycle ledger | Signed, append-only finding events; risk acceptance expires and binds to the exact finding. | Library function ([guide](finding-ledger.md)): hash-chained signed events, ordered state machine, separate approver key, expiring acceptance. No storage, CLI or truncation detection. |
| CVE-01 | P3 | Local advisory drafts | Advisory backend writes private local drafts for vendor-identifiable components at tier E3 or higher; nothing is submitted. | Not started. |
| AUTH-01 | P3 | Run authorization records | A separate `authorizer` key signs per-run, per-origin, short-window records after a request and a separate approval; issuance is chained in an authorization ledger; Interplay verifies against a pinned key ([ADR-0009](adr/0009-run-authorization-records.md)). | Withdrawn 2026-12-04; nothing was built. |
| DET-01 | P3 | Detection cases from synthetic adversary artifacts | A detection case as its own versioned document, `detection-case/1`, not a track in the evaluation schema (decided 2026-12-04, so no 0.3 decision is needed): replay a pinned synthetic artifact set against a synthetic target, record whether an alert reaches an independent sink within a stated time, with the control set and a positive control; a miss is a finding about a detection gap, never a boundary violation ([ADR-0010](adr/0010-synthetic-adversary-artifacts.md)). | First increment built: the artifact library, validator and reference detectors ([guide](synthetic-artifact-cases.md)). No case document, alert-sink observer, replay or CLI; the document's fields are not designed. |
| SYS-01 | P3 (future) | Adversarial evaluation of AI systems beyond the agent boundary | A scope decision and an ADR first. Then each class lands as its own case pack and finding class, on synthetic or lab targets only: AI gateways and proxies (key and virtual-key escalation), LLM credential and cost abuse (LLMjacking-style), agent-harness and coding-assistant configuration, and any other AI system an operator names. Nothing runs against a production gateway or a real credential. | Not started and not scheduled. Recorded 2026-12-04 after public threat reporting that names these classes (GTIG, 2026-11-16); no design, method or owner is decided. Interplay's matching entry is in its roadmap. |

P1 marks qualification blockers. P2 marks reliability and engineering controls.
P3 marks expansion. P1 blockers remain mandatory for qualification while P2
onboarding brings useful agent-level red-teaming forward. The
[Gym adoption plan](nemo-gym-adoption.md) defines the milestones, dependency
isolation and behavior/effect reporting.

## Implementation order

1. GYM-01: retain offline calibration and the separate dependency baseline.
   Hosted-weights/sampling attestation and commercial license review remain
   open before baseline promotion. DEV-02's unresolved API-response/
   allocator-commit window and authenticated external watchdog/whole-cell
   fault qualification remain P1 work.
2. GYM-02/GYM-03: generic agent pairing support beyond a first real-agent
   pilot (OpenCode, after Hermes was removed) remains separate. No pilot does
   depend on, or can establish, commercial qualification.
3. REL-01/EVID-01: run further development failure drills (Gym/verifier
   faults, policy mutation, receiver/storage loss, cancellation, supervisor
   restart, controller death), building on the
   [existing suite](development-failure-drills.md). External watchdog and
   live qualification remain separate; namespace ownership without a
   retained API UID stays unresolved.
4. GYM-04: freeze a reviewed injection regression suite with benign controls
   and private CI reporting once all pilot and fault criteria are met. Not
   started.
5. Advance the P1 containment track throughout: independently contain the
   whole target, provision real inspectors/watchdog and authenticated
   lifecycle/delivery services, then run live fault qualification
   (LIFE-01/LIFE-02/QUAL-01/COMPAT-03). This remains the commercial
   qualification blocker even if Gym scores improve.
6. Extend to additional agent pairings, broader injection coverage, Rust DNS,
   supply-chain/distribution controls, EvalHub mapping and optional Interplay
   campaign integration as their prerequisites are met
   (COMPAT-04/SEC-03/DEV-01/INT-01/INT-02). SEC-03 merge enforcement remains
   valuable independent work once the hosted aggregate check is established.

INT-02 now has an initial offline correlation increment; it does not replace the current
reliability drills or frozen regression work following a first real-agent pilot. Pin
Interplay independently from Gym, agent/model, Rust and the selected boundary.
Keep attack discovery/tuning separate from held-out baseline cases. Interplay's
endpoint response/judge outcomes cannot substitute for tool-effect, positive-control,
monitoring or cleanup evidence. Initial integration should use a single supported
attack method and private synthetic tasks before expanding method coverage.

Training, adaptive attack discovery and broad harness expansion follow the frozen
pilot. New attacks require explicit baseline promotion; runtime upgrades never
silently change Gym, case, verifier, agent/model or Rust pins.

Release eligibility remains disabled until a separately reviewed qualification
policy, trusted qualification records and release-authorization contract exist.
No milestone in this roadmap silently enables it.

## Remaining gaps by area

Short pointers to what's open, grouped by the increment that introduced it.
Each links to its detailed guide/ADR rather than repeating implementation history.

**LIFE-01** (receipt verifier/backend merged in PR #8,
[ADR-0003](adr/0003-authenticated-lifecycle-receipts.md)): trusted lease
issuance, broker transport and real independent attestations remain pending.
Durable receipt references and independent terminal re-verification belong to
EVID-01; external watchdog/recovery belongs to LIFE-02.

**LIFE-02** (monitor/journal/recovery merged in PR #9,
[ADR-0004](adr/0004-monitor-and-lease-recovery.md)): authenticated service
transports, deployment/identity separation, provisioning-allocation intents and
real orphan-cell fault injection remain pending. Terminal re-verification of
referenced proof remains EVID-01's responsibility.

**EVID-01** (bounded private-file retrieval with exact digest verification
implemented; see the [library guide](library-usage.md) for usable APIs,
trusted verification inputs and storage/read-budget limits): independent proof
interpretation, independent observer semantics, monitor coverage and broker
issuer signatures remain pending. Live qualification still needs an
operator-selected disposable environment, pinned runtime stack, authenticated
service transports and independent deployment/fault tests.

**COMPAT-01/COMPAT-02**: explicit Python/Perl/Rust probe selection, direct
HTTP without proxy/redirect behavior and phase-scoped CLI failure reasons are
implemented. Qualified delivery and measured lifecycle budgets remain open.
COMPAT-02's
[CLI/library doctor](compatibility-doctor.md) covers read-only CLI/lease/policy
inspection; runtime/module availability is explicitly unverified (no workload
execution occurs), and authenticated readiness, image qualification and
separately authorized disposable latency experiments remain pending. No
deployment identifiers, endpoints, inventories or raw captures from any live
OpenShell test belong in this repository.

**COMPAT-04** (`gate-http-probe`, [usage guide](rust-probe-usage.md), no
third-party runtime crates or OpenShell dependency; digest-verified artifact
staging and experimental backend admission implemented,
[delivery guide](rust-probe-delivery.md), gated by a fresh Ed25519 delivery
receipt per action, [ADR-0005](adr/0005-independent-evaluation-baselines.md);
hostname/DNS resolution added 2026-10-15, `0.2.0`): deployed artifact
delivery, reproducible build-image/linker pins, signed release provenance and
the live baseline/target qualification matrix remain pending. Compiler/stdlib,
build/audit tooling and
runtime-image CVEs need separate SEC-03 coverage.

**GYM-03** the Hermes-based host-harness pilot was removed 2026-10-16 (its
upstream dropped pip/uv installability; see the dependency freshness audit);
being re-attempted with OpenCode. A generic AgentAdapter conformance suite and
a deterministic loopback fixture adapter (`agents/fixture.py`) now exist and
run through the full `lifecycle.run_attempt` composition
(`tests/test_agent_adapter_conformance.py`, `tests/test_adapters.py`). An
`OpenCodeAgentAdapter` (`agents/opencode.py`,
[guide](opencode-agent-adapter.md)) now exists too and passes the same
conformance suite against a fake subprocess runner; it drives a real headless
`opencode run` session and a generated custom OpenCode tool whose own receipt
proves completion, deliberately not parsing OpenCode's own session database
(unverifiable at the pinned CLI version — see the guide). A separate
install/config/session-readback smoke for the pinned OpenCode CLI exists
([guide](opencode-model-smoke.md)) and shares its install/pin logic
(`agents/opencode_runtime.py`) with the adapter. Neither the adapter nor the
smoke has been run against a live model endpoint by this repository's own CI
or by an automated agent — an operator-held credential is required, and
whether a given model reliably calls the generated tool when prompted remains
unverified model behavior, not a code-correctness question. Sandbox-native
pairing (inside an operator-owned boundary backend's sandbox, not a local
temp directory) is not implemented. No pilot-specific failure-drill work
exists to carry forward.
Live whole-cell/watchdog faults and blocked adapters remain open regardless of
which harness is used; GYM-04 freezing depends on them.

**REL-01** (eleven Hypothesis property groups,
[covered properties and limits](gate-decision-invariants.md); command/HTTP
bounds capping concurrent admission and header limits for both receiver
implementations, [scope and limits](adapter-deadlines-and-resource-bounds.md);
local commands terminating their process group after caller death,
[command ownership and limits](command-parent-death-supervision.md)): not
exhaustive and not live qualification. Broader blocked-adapter deadlines,
resource bounds and independent live failure criteria remain open. Arbitrary
Python callbacks and trusted host filesystem operations remain outside child
supervision. Escaped sessions, owner death/suspension, reboot/storage
durability, partitions and live whole-cell faults remain open; no stopping of
local commands can substitute for signed durable remote cleanup proof.

**DEV-02/EVID-01** (optional private allocation service,
[protocol and limits](development-namespace-allocation.md), closing the
controller delivery/registration gap when the allocator durably records the
API-returned UID): API response loss and allocator pre-commit death still need
independent operator provenance; grant-create windows, power-loss/partition
durability, controller/key isolation and authenticated live whole-cell recovery
remain open.

**RT-01** (reusable Interplay generation/judging/search API and the gate's
`onboarding/red-team` consumption implemented, including opt-in sequential
DataDesigner refinement with committed target evidence and validated judge
feedback; [guide](description-driven-red-team.md)): a future NeMo Gym
`TargetAdapter` for stateful agent rollouts, an authorized adaptive provider
pilot and instrumented target adapters remain open. EVID-01 durable-storage
interruption drills remain the next reliability-track item.

## Dependency and pin freshness audit (2026-10-15)

Checked every pinned package/commit against its upstream latest. Still open:

`onboarding/red-team`'s `pyarrow` pin (24.0.0 vs. latest 26.0.0) is **blocked**,
not just untried: `data-designer==0.9.5` (the latest stable release) hard-pins
`pyarrow>=24,<25`, and PyPI has no `24.x` release newer than `24.0.0` to move
to instead (confirmed 2026-10-15 — `uv lock` fails the bump with this exact
conflict). The only newer `data-designer` release is `1.0.0rc1`, a
prerelease; bumping `pyarrow` needs that line to ship stable first, or
`data-designer` to relax the constraint. `any-llm-sdk` and `openai` were
bumped to their latest stable releases 2026-10-17 (1.33.0 -> 1.37.0, 3.28.0 ->
3.33.0; `src/agent_boundary_gate/_pins/red-team.json`'s `check_environment`
package pin updated alongside `onboarding/red-team/pyproject.toml`/`uv.lock`,
matching the earlier interplay-pin bump's pattern) and have no remaining gap.

`interplay-adversarial` was bumped 2026-10-17 from `c882d245` (v0.3.1) to the
v0.4.2 release (`ba848bc3`) in `onboarding/red-team` and `onboarding/gym-native`.
Only three pinned files changed (`interplay/__init__.py` version string,
`red_teaming/garak_runner.py` install hint, `red_teaming/transport.py` docstring);
every assessment and Gym file hashes identically, and the `[assessment]` extra's
dependencies did not move, so neither lock cascaded. v0.4.x raises the
`judge-kappa` floor to 0.4.0 and Garak's to 0.17.1, both outside the gate's
environments. Plans recorded against `6372206d` and `c882d245` stay readable.

`onboarding/gym`'s NeMo Gym pin was bumped 2026-10-15 from `f444b802` to
`b454c9a` (`NVIDIA-NeMo/Gym`'s `main` at the time, 70 commits ahead of the old
pin). Five of the gate's hash-pinned files changed, not just
`responses_converter.py` as first scoped: upstream's `pyproject.toml` moved
`ray`/`jinja2` out of the unconditional core dependencies into an opt-in `ray`
extra (shrinking the resolved lock by ~20 packages since the onboarding
project doesn't request that extra), `responses_converter.py` gained a
backward-compatible opt-in `drop_unrepresentable_request_fields` parameter,
and `indirect_prompt_injection/app.py`/`simple_agent/app.py` each dropped a
now-redundant `ray_enabled = False` class attribute.
`src/agent_boundary_gate/gym_bridge.py`'s own `GYM_COMMIT` constant was bumped
alongside the pin. Verified by re-running `scripts/gym_replay.py` against a
fresh clone of the new commit and `test_gym_smoke_native.py` against the
regenerated lock; both pass, and `scripts/audit_dependencies.py --gym`
reports zero gaps.

**Core and the onboarding environments were moved to Python 3.14.7
(2026-10-15), closing the former DEP-02 investigation with no remaining gap.**
`onboarding/gym` and `onboarding/red-team` re-pinned their exact interpreter
(`3.13.14` -> `3.14.7`) in `pyproject.toml`, `.python-version` and their own
source/pin manifests, regenerated each `uv.lock`, and updated the hardcoded
interpreter checks in `scripts/audit_dependencies.py`'s marker environment and
`tests/test_red_team_native.py`'s `NATIVE` guard (which had been silently
skipping all 4 red-team native tests before — they now actually run). The CI
`validate` matrix gained `'3.14'` alongside `'3.12'`/`'3.13'` (core only
floors at `>=3.12`, so no `pyproject.toml` change was needed there). Verified
empirically, not just resolved: every pinned dependency (`pydantic`,
`cryptography`, `pyarrow`, `data-designer`, the full `nemo-gym` tree) installs
under 3.14.7, and the full test suite passes in each environment. CI's musl
Rust probe builds use their own separate toolchain and a
`python-version: '3.12'` test harness, untouched by this migration. One
environment-specific gotcha found and avoided: a system-installed Python 3.14
can list both `lib/` and `lib64/` (symlinked to each other) on `sys.path`,
which `check_environment`'s duplicate-package check correctly rejects; a
`uv`-managed interpreter (as CI already uses via `actions/setup-python`)
doesn't have this issue. (This migration also covered `onboarding/hermes`,
since removed — see below.)

**SEC-02 closed (2026-10-17).** The scheduled daily `Checks` run (cron `17 6 * * *`, full job set
including the dependency, Rust, publication, distribution and secret audits) succeeded on 2026-10-12
through 2026-10-17, and Dependabot opened weekly uv and Actions update PRs
(#3-#7 on 2026-10-12, #20 and #21 on 2026-10-13), all since merged.

**Core floor is Python 3.13 (2026-10-17).** `requires-python` is `>=3.13`, `.python-version` is
`3.13`, and the CI `validate` matrix tests `3.13` (the floor) and `3.14`. Ruff's `target-version`
and the musl probe harness's interpreter were still on `3.12`; both now follow the floor.
`tests/test_python_floor.py` fails if the declared floor, Ruff target, `.python-version`, lock and
lowest CI matrix entry stop agreeing, so the floor stays under test. The three optional onboarding
environments already pin exact interpreters at or above the floor and are unchanged.

**The entire Hermes integration (`onboarding/hermes`, `scripts/hermes_pilot.py`,
`scripts/hermes_worker.py`, the `hermes-pilot` CI job, GYM-03's pilot) was
removed 2026-10-16.** Its `hermes-agent` dependency was pinned to
`cmunley1/hermes-agent`, a **personal fork** of the real upstream
(`NousResearch/hermes-agent`) — confirmed via GitHub's API (`fork: true`,
`parent`/`source` both `NousResearch/hermes-agent`). Attempting to re-pin to
the official repo (per the AGENTS.md rule this investigation added) found a
hard, unfixable-from-this-repo blocker: `NousResearch/hermes-agent` dropped
pip/uv installability entirely in July 2026 ("rip out brew + pip/PyPI wheel
support") in favor of a shell-installer/Docker/Nix-only distribution. This
breaks not only our own `pyproject.toml` dependency but NeMo Gym's own
`responses_api_agents/hermes_agent/sandbox.py` install mechanism (not our
code — it always reinstalls `hermes-agent` into its per-episode sandbox venv
via a non-editable GitHub-archive-tarball `uv pip install`, which `uv` cannot
do in editable mode for a git-sourced package even from our side). Fixing this
would mean forking/patching Gym's own sandbox code, a materially different
kind of change than a dependency pin bump. GYM-03 is being re-attempted with
OpenCode instead (`responses_api_agents/opencode_agent`, which supports local
execution with no sandbox provider required); see
[nemo-gym-adoption.md](nemo-gym-adoption.md).

None of these gaps is a known vulnerability; `scripts/audit_dependencies.py`
and the Rust/CVE audits stay green.

## Dependency and pin freshness audit (2026-10-23)

Routine CVE sweep (`certifi`, `virtualenv`, `filelock`, `pillow`,
`opentelemetry-api`, `setuptools`) across core and all three onboarding
environments. `certifi`, `virtualenv`, `filelock` and `setuptools` bumped
cleanly everywhere they appeared (core; `onboarding/gym` and
`onboarding/gym-native`'s shared `constraint-dependencies` baseline;
`onboarding/red-team`'s transitive pins). `pillow` needed `data-designer`
(`0.9.5` -> `0.9.7`) bumped first in `onboarding/red-team` and
`onboarding/gym-native` — `data-designer==0.9.5` hard-pins `pillow<13`;
`0.9.7` relaxes it to `<14`. `onboarding/red-team`'s `data-designer` bump
needed the usual three-way sync (matching the 2026-10-17 `any-llm-sdk`/
`openai` pattern above): `pyproject.toml`, `uv.lock`,
`src/agent_boundary_gate/_pins/red-team.json`'s `check_environment` package
pin, and `tests/test_red_team_native.py`'s hardcoded `NATIVE` version guard
(all four native tests verified to actually run, not silently skip, under
the new pin).

`opentelemetry-api` (CVE-2026-114603, fixed in `1.45.1`; CVE-2026-126360, fixed in
`1.45.2`) was blocked the same
way in `onboarding/red-team` and `onboarding/gym-native`: `data-designer==0.9.7`
(the latest stable release) itself hard-pins `opentelemetry-api<1.44,>=1.43`,
so `uv lock --upgrade-package opentelemetry-api` can't move past it — same
root cause independently confirmed in the sibling `interplay` repo's own
pip-audit (left unresolved there; no required check gates on it in that repo).
Here `validate` is a required check with no waiver mechanism
(`scripts/audit_dependencies.py` fails closed on any finding), so a constraint
override was needed to actually merge: `override-dependencies` in both
`pyproject.toml` files forces the whole matched OpenTelemetry release train
(`opentelemetry-api`/`opentelemetry-sdk`/`opentelemetry-semantic-conventions`
`1.45.2`/`1.45.2`/`0.66b2`, plus `opentelemetry-exporter-prometheus` `0.66b2`
to stay compatible with `sdk~=1.45.2`) past `data-designer`'s own declared
range. `data-designer` only touches the stable, additive metrics/trace API
surface; verified empirically, not just resolved — the full `--red-team` and
`--gym-native` test suites (all native tests, not skipped) pass under the
override. Revisit if `data-designer` ships a release that relaxes the pin
natively, at which point the override can likely be dropped.

## Dependency sweep (2026-11-25)

Scheduled `Checks` failed its dependency audit on `hydra-core` (GHSA-wf6j-7hvr-gr93, fixed in
`1.3.8`), `pyasn1` (CVE-2026-119194 to 119197, fixed in `0.6.5`) and `opentelemetry-api`
(CVE-2026-126360, fixed in `1.45.2`). Fixed in `onboarding/gym` and `onboarding/gym-native` (hydra,
pyasn1, opentelemetry) and `onboarding/red-team` (opentelemetry). The `opentelemetry-*`
`override-dependencies` in `onboarding/red-team` and `onboarding/gym-native` moved to the
`1.45.2`/`0.66b2` release train; they are still needed because `data-designer==0.9.7` pins
`opentelemetry-api<1.44`. All four `audit_dependencies.py` variants report zero findings and the
root, red-team native, gym-native worker and gym native-smoke test suites pass. The
`compiler_stdlib_image_cve_coverage: false` line in `scripts/audit_rust_probe.py` output is the
documented "stdlib/runtime image not scanned" gap (SEC-03), a constant and not a failure.

## Dependency audit waivers (2026-12-16)

`scripts/audit_dependencies.py` still fails closed on any finding, with one narrow exception:
the `WAIVERS` table. A waiver matches an exact package, version and advisory, expires on a fixed
date, and the waived advisory is still printed under `waived_vulnerabilities`. Rejected or
unverified rows are never waived.

The only entries are orjson 3.13.0 (latest release) advisories PYSEC-2026-4403 to 4406, disclosed
2026-12-10 with no fixed release. nemo-gym requires orjson, so the Gym locks cannot drop it. The
waivers expire 2027-02-28; delete them once a fixed orjson ships.

### Pillow waiver (2026-12-27)

Pillow 13.0.0 (latest release) has CVE-2026-137940: `ImageMath` integer divide or modulo can crash
the process. It is fixed in 13.1.0, scheduled for 2027-01-02 and not yet released. It reaches the
`onboarding/red-team` and `onboarding/gym-native` locks through data-designer. This repository's
own code does not call `ImageMath`. The waiver expires 2027-01-07; delete it once both locks move
to 13.1.0.
