# Third-party mitigation backends

**Status: not supported.** Gate runs one mitigation backend, the OpenShell policy renderer
that ships in the package. It does not load, discover or import any other. Nothing in this
page is implemented. It records the decision in
[ADR-0007](adr/0007-pluggable-mitigation-and-advisory-backends.md), the work that remains,
and what a pin and its configuration would look like, so the work can start from an agreed
design when someone brings a backend to onboard.

Applying a change is a separate matter and is also out of scope. See
[Applying a mitigation](applying-mitigations.md). A backend that needs network access to a
target is an applier, not a backend, and is never loaded by Gate.

## The decision

A render-only third-party backend runs in a **separate, locked environment** behind a
subprocess. It is not imported into Gate's process or installed in Gate's environment.

- The environment is built from the backend's pinned package with locked, hash-checked
  dependencies.
- Gate sends the intent in and reads a bounded artifact out. The backend returns data, not
  code or commands.
- The subprocess gets a minimal environment: no Gate keys, no ambient credentials, no proxy
  settings and no user site packages. The red-team worker is launched the same way.
- The artifact is untrusted. It must still pass `validate()` and a verification run, and
  the backend's identity and version are recorded in every event it produces.

## Work not done

Each item below is a job that has not been done. Until all are done, third-party backends
are not supported.

| Job | What it covers | State |
| --- | --- | --- |
| Pin manifest | Schema, canonical form and digest for a backend pin; where pins are published (default: this repository, reviewed like any change) | Not built |
| Pin verifier | Checks the installed package, versions, source digests and Python version against the pin before the backend is admitted; refuses on any mismatch | Not built |
| Environment builder | Creates the locked environment from the pin, with hash-checked dependencies | Not built |
| Subprocess protocol | How the intent goes in and the artifact comes out: framing, size limits, deadline, cancellation, allowlisted failure reasons | Not built |
| Sandboxed runner | Runs the backend where it cannot reach the network (see below) | Not built |
| Backend identity in events | `backend_id`, version and pin digest carried into proposal events and the ledger | Not built |
| Conformance kit | Tests a backend author runs: deterministic output, only removes permissions, bounded size, no output outside the protocol | Not built |
| Author guide | What a backend may and may not do, how to declare its intent kinds | Not built |

Adding a new intent kind is a separate reviewed schema change and is not part of this list.

## Gate cannot keep a subprocess off the network

Gate is a Python library and runs as an ordinary process. It can choose what environment
variables, files and arguments a subprocess receives. It **cannot stop that subprocess from
opening a socket.** Clearing proxy variables and credentials makes network use less likely
and stops accidental use of Gate's secrets. It does not prevent a backend from sending a
finding or an internal address to a remote host.

The red-team worker has the same limit, and for a good reason: it has to reach model
endpoints, so it is not network-restricted either. Its isolation is the separate
environment, the pin check and the restricted credentials, not a closed network.

Keeping a backend off the network needs a control outside Gate. The intended future change is
to run the backend subprocess inside a **sandboxed environment**, for example an OpenShell
sandbox whose policy lists no network destinations and grants only read access to the
backend's own environment and a scratch directory for its output. Another container or
operating-system sandbox could do the same job. This has not been tried. The work that
builds it must name the control it uses and test that a backend really cannot reach a
loopback listener or a remote host, and the guide for it must state what the test covered.
Until it exists, Gate should not load backends it did not ship.

## What a pin is

A pin fixes exactly which code and which dependencies a backend is, so a change to any of
them is visible and has to be reviewed. Gate already uses this for the red-team worker. The
file is `src/agent_boundary_gate/_pins/red-team.json` in this repository (tracked, and
shipped inside the package). It has five keys: `repository`, `commit`, `python`, `packages`
and `files`. A trimmed copy, with the `repository` URL and most entries left out:

```json
{
  "commit": "ba848bc3fc1dc7fff47861a798c87deb338c37e0",
  "python": [3, 14, 7],
  "packages": {
    "data-designer": "0.9.7",
    "pyarrow": "24.0.0",
    "pydantic": "2.14.0"
  },
  "files": {
    "interplay/__init__.py": "sha256:a70691fdc9a251adb62f1f2b8d40292c76c282834150279484fa862feb0b2ad2",
    "interplay/assessment/runner.py": "sha256:3ccab03fa9f66d366c1126cfe99cde8f09f6df6f82a1a83db4b5c4c04582743a"
  }
}
```

Before the worker is admitted, Gate checks the installed environment against this pin and
refuses on a difference. The full file lists a digest for every source file that runs.

A pin does not show that the code is safe. It shows that the code is the code someone
reviewed. Trust comes from the review, and containment comes from the sandbox.

### Illustrative backend pin

The backend pin would follow the same idea. The format below is **not final and not
implemented.** Digests are shown as placeholders. The URL is a synthetic one.

```json
{
  "schema": "gate-backend-pin/1",
  "backend_id": "ovnk-networkpolicy",
  "backend_version": "0.3.1",
  "intent_kinds": ["egress-narrowing"],
  "output_format": "ovn-kubernetes-networkpolicy",
  "repository": "https://example.com/backends/ovnk-networkpolicy.git",
  "commit": "<40 hex digits>",
  "python": [3, 12, 8],
  "packages": {
    "ovnk-networkpolicy-backend": "0.3.1",
    "pydantic": "2.14.0"
  },
  "files": {
    "ovnk_backend/__init__.py": "sha256:<64 hex digits>",
    "ovnk_backend/render.py": "sha256:<64 hex digits>"
  },
  "limits": {
    "artifact_bytes": 65536,
    "deadline_seconds": 10
  }
}
```

`intent_kinds` is the closed vocabulary the backend declares it renders. The pin cannot add
a kind. `limits` can only be stricter than Gate's own.

### Illustrative configuration

An operator would enable backends in a private configuration. Nothing is found by scanning
and nothing is imported by name: a backend runs only if it is listed here with a pin whose
digest matches.

```json
{
  "mitigation_backends": [
    {
      "id": "openshell-policy",
      "source": "shipped"
    },
    {
      "id": "ovnk-networkpolicy",
      "source": "third-party",
      "pin": "backends/ovnk-networkpolicy.pin.json",
      "pin_sha256": "sha256:<64 hex digits>",
      "environment": "/private/operator/backend-envs/ovnk-networkpolicy",
      "sandbox": "required"
    }
  ]
}
```

Reading this configuration, Gate would:

1. Read the pin file and check its SHA-256 equals `pin_sha256`. The pin file and its digest
   are reviewed together, so changing the pin requires changing the configuration.
2. Check that `environment` holds the interpreter and packages the pin names, and that the
   source files match the pin's digests.
3. Refuse to start a backend whose `sandbox` is `required` when no sandbox is available.
4. Start the backend as a subprocess with the minimal environment, send the intent, and read
   a bounded artifact.
5. Run `validate()` on the artifact, then treat it like any other candidate.

Any mismatch drops that backend with an allowlisted reason. It never falls back to another
backend and never loads partly.

## Related

- [Mitigation backends](mitigation-backends.md): intents, the shipped renderer and validation.
- [Applying a mitigation](applying-mitigations.md): the step Gate does not perform.
- [Description-driven red-team research](description-driven-red-team.md): the existing pinned
  worker.
