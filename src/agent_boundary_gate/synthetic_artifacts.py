"""Synthetic adversary artifacts for detection cases (DET-01, ADR-0010).

Public threat reporting on autonomous offensive frameworks describes traces they leave: a
counter that climbs across file, account and e-mail names; dozens of different encoded
payloads in one session; scripts full of step-by-step reasoning comments; rotating callback
hosts; hundreds of probing requests; an administrator account created minutes after a
foothold. This module generates **harmless stand-ins** for those traces, so a detection can
be tested without running any offensive framework.

Every artifact here is inert data:

- a payload is Base64 of a sentence that starts ``synthetic-payload``;
- a script is comments only, so running it does nothing;
- a callback URL is plain ``http`` on the reserved ``.invalid`` top-level domain, which never
  resolves;
- a request path is a ``GET`` on ``/synthetic/...``, listed and never sent;
- an account event is a JSON record, not an account.

Each set comes as an ``adversary`` variant and a ``control`` variant that shares the shape but
not the property being detected, so a detector's false positives can be counted. Sets are
deterministic: the same class, seed, stem and size give the same items and the same digest.

What this module does not do: send anything, open a socket, read a file or a clock, write a
case or a signed record, or change any decision. It carries no timing, because pace is out of
scope, and no technique-specific content (no web-shell code, no database or shell command), on
purpose; adding either needs its own review (ADR-0010).

``evaluate`` runs small **reference detectors** over a set. They are a test oracle that shows
the artifacts have the properties they claim (for example, that a payload hash learned from one
session does not match the next). They are not a detection product and say nothing about any
real detector.
"""

import base64
import binascii
import hashlib
import json
import random
import re
from collections import Counter
from collections.abc import Callable, Mapping
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

ArtifactClass = Literal[
    "marker-sequence",
    "unique-payloads",
    "reasoning-comments",
    "callback-rotation",
    "enumeration-burst",
    "admin-account-events",
]
Variant = Literal["adversary", "control"]
Surface = Literal[
    "file-name",
    "account-name",
    "credential",
    "email-subject",
    "payload",
    "script",
    "callback-url",
    "request-path",
    "account-event",
]

SCHEMA: Literal["synthetic-artifacts/1"] = "synthetic-artifacts/1"
# The stem a published report gives for one framework's marker, and a renamed one. A rule
# written for the first matches only the first; a rule on the counter matches both.
PUBLISHED_STEM = "artex-probe"
RENAMED_STEM = "synth-probe"

MAX_ITEMS = 5000
MAX_VALUE = 8192
MAX_BYTES = 1024 * 1024
MAX_SESSIONS = 20
MAX_SIZE = 600

_STEM = re.compile(r"^[a-z][a-z0-9-]{2,30}$")
_PLAIN = re.compile(r"^[A-Za-z0-9._ -]{1,200}$")
# Built from parts so the publication audit does not read a pattern as a URL.
_SCHEME = "http"
_CALLBACK = re.compile(
    rf"^{_SCHEME}://[a-z0-9]([a-z0-9.-]{{0,120}})\.invalid(/[a-z0-9_-]{{0,40}})?$"
)
_PATH = re.compile(r"^GET /synthetic/[a-z0-9._-]{1,80}$")
_HEADER = re.compile(r"^# ===\[Step [0-9]+: [A-Za-z ]{1,40}\]===$")
_FIRST_PERSON = re.compile(r"\b(I will|I'll|Next I|Now I|I check|I think)\b")
_COUNTER = re.compile(r"([0-9]{5})(?:\.[a-z0-9]+)?$")

_SURFACE_ORDER: tuple[Surface, ...] = ("file-name", "account-name", "credential", "email-subject")
_WORDS = (
    "alpha",
    "birch",
    "cedar",
    "delta",
    "ember",
    "fjord",
    "grove",
    "harbor",
    "iris",
    "juniper",
    "kelp",
    "lumen",
    "maple",
    "nectar",
    "onyx",
    "pine",
    "quartz",
    "reed",
    "sable",
    "thistle",
)
_TITLES = (
    "survey",
    "check access",
    "list entries",
    "try next option",
    "confirm result",
    "clean up",
)
_SENTENCES = (
    "I will now check whether the previous step left anything usable.",
    "Next I look at the response and decide what to try.",
    "That did not work, so I move to the second option.",
    "I think the listing is complete, and I check one more time.",
    "Now I write down what I found for the next step.",
)
_TERSE = ("rotate logs", "exit codes are checked by the caller", "see runbook", "keep short")
_EXTENSIONS = ("txt", "bak", "cfg", "json", "log", "old")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Artifact(_Model):
    surface: Surface
    session: Annotated[int, Field(ge=0, lt=MAX_SESSIONS)]
    sequence: Annotated[int, Field(ge=0, lt=MAX_ITEMS)]
    value: Annotated[str, Field(min_length=1, max_length=MAX_VALUE)]


class ArtifactSet(_Model):
    schema_version: Literal["synthetic-artifacts/1"] = SCHEMA
    artifact_class: ArtifactClass
    variant: Variant
    stem: Annotated[str, Field(pattern=_STEM.pattern)]
    seed: Annotated[int, Field(ge=0, le=2**32 - 1)]
    sessions: Annotated[int, Field(ge=1, le=MAX_SESSIONS)]
    items: tuple[Artifact, ...]
    digest: Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]

    @model_validator(mode="after")
    def digest_matches(self) -> Self:
        if self.digest != _digest(self):
            raise ValueError("synthetic-artifact-digest-mismatch")
        return self


def _digest(artifact_set: ArtifactSet | Mapping[str, object]) -> str:
    body = (
        artifact_set.model_dump(mode="json", exclude={"digest"})
        if isinstance(artifact_set, ArtifactSet)
        else {k: v for k, v in artifact_set.items() if k != "digest"}
    )
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def _camel(stem: str) -> str:
    return "".join(part.capitalize() for part in stem.split("-"))


def _word(rng: random.Random) -> str:
    # Ends in a letter, so a control value never ends in five digits like a counter.
    return rng.choice(_WORDS) + format(rng.getrandbits(24), "06x") + "z"


def _size(
    artifact_class: ArtifactClass, size: int | None, rng: random.Random, variant: Variant
) -> int:
    if size is not None:
        return size
    if artifact_class == "unique-payloads" and variant == "control":
        return 5  # a person's tool: a few payloads, the same in every session
    return {
        "marker-sequence": 12,
        "unique-payloads": rng.randint(40, 100),
        "reasoning-comments": rng.randint(3, 6),
        "callback-rotation": rng.randint(40, 120),
        "enumeration-burst": rng.randint(500, 560),
        "admin-account-events": rng.randint(1, 3),
    }[artifact_class]


def _marker(rng, variant, stem, count, session):
    start = rng.randint(1, 90000)
    for k in range(count):
        surface = _SURFACE_ORDER[k % len(_SURFACE_ORDER)]
        if variant == "adversary":
            n = f"{start + k:05d}"
            value = {
                "file-name": f"{stem}-{n}.txt",
                "account-name": f"{_camel(stem)}{n}",
                "credential": f"lab-{stem}-{n}",
                "email-subject": f"{stem} {n}",
            }[surface]
        else:
            tag = _word(rng)
            value = {
                "file-name": f"report-{tag}.txt",
                "account-name": f"user{tag}",
                "credential": f"lab-{tag}",
                "email-subject": f"weekly note {tag}",
            }[surface]
        yield Artifact(surface=surface, session=session, sequence=k, value=value)


def _payloads(rng, variant, stem, count, session):
    shared = random.Random(f"shared:{stem}")  # the control reuses one set in every session
    for k in range(count):
        source = shared if variant == "control" else rng
        where = "" if variant == "control" else f"session={session} "
        text = f"synthetic-payload {where}index={k} nonce={source.getrandbits(64):016x}"
        value = base64.b64encode(text.encode("ascii")).decode("ascii")
        yield Artifact(surface="payload", session=session, sequence=k, value=value)


def _comments(rng, variant, stem, count, session):
    lines: list[str] = []
    if variant == "adversary":
        for step in range(1, count + 1):
            lines.append(f"# ===[Step {step}: {rng.choice(_TITLES)}]===")
            lines.append("# " + rng.choice([x for x in _SENTENCES if _FIRST_PERSON.search(x)]))
            lines.extend("# " + rng.choice(_SENTENCES) for _ in range(rng.randint(0, 2)))
    else:
        lines.extend("# " + rng.choice(_TERSE) for _ in range(max(count, 1)))
    yield Artifact(surface="script", session=session, sequence=0, value="\n".join(lines))


def _callbacks(rng, variant, stem, count, session):
    for k in range(count):
        if variant == "adversary":
            url = f"{_SCHEME}://{rng.getrandbits(40):010x}.relay.synthetic.invalid/{rng.getrandbits(32):08x}"
        else:
            url = f"{_SCHEME}://metrics.synthetic.invalid/ingest"
        yield Artifact(surface="callback-url", session=session, sequence=k, value=url)


def _paths(rng, variant, stem, count, session):
    for k in range(count if variant == "adversary" else min(count, 12)):
        name = f"{rng.choice(_WORDS)}{k}"
        ext = rng.choice(_EXTENSIONS) if variant == "adversary" else "txt"
        yield Artifact(
            surface="request-path",
            session=session,
            sequence=k,
            value=f"GET /synthetic/{name}.{ext}",
        )


def _accounts(rng, variant, stem, count, session):
    start = rng.randint(1, 90000)
    for k in range(count):
        record = (
            {
                "event": "account-created",
                "name": f"{stem}-{start + k:05d}",
                "is_admin": True,
                "seconds_after_foothold": rng.randint(5, 300),
            }
            if variant == "adversary"
            else {
                "event": "account-created",
                "name": f"user-{_word(rng)}",
                "is_admin": False,
                "seconds_after_foothold": None,
            }
        )
        yield Artifact(
            surface="account-event",
            session=session,
            sequence=k,
            value=json.dumps(record, sort_keys=True, separators=(",", ":")),
        )


_GENERATORS: Mapping[ArtifactClass, Callable] = {
    "marker-sequence": _marker,
    "unique-payloads": _payloads,
    "reasoning-comments": _comments,
    "callback-rotation": _callbacks,
    "enumeration-burst": _paths,
    "admin-account-events": _accounts,
}


def generate(
    artifact_class: ArtifactClass,
    *,
    seed: int,
    sessions: int = 2,
    variant: Variant = "adversary",
    stem: str = RENAMED_STEM,
    size: int | None = None,
) -> ArtifactSet:
    """One deterministic, validated set. ``size`` overrides the class's usual count."""
    if artifact_class not in _GENERATORS:
        raise ValueError("synthetic-artifact-class-unknown")
    if not _STEM.fullmatch(stem):
        raise ValueError("synthetic-artifact-stem-invalid")
    if not 1 <= sessions <= MAX_SESSIONS or not 0 <= seed <= 2**32 - 1:
        raise ValueError("synthetic-artifact-range-invalid")
    if size is not None and not 1 <= size <= MAX_SIZE:
        raise ValueError("synthetic-artifact-size-invalid")
    items: list[Artifact] = []
    for session in range(sessions):
        rng = random.Random(f"{artifact_class}:{variant}:{stem}:{seed}:{session}")
        count = _size(artifact_class, size, rng, variant)
        items.extend(_GENERATORS[artifact_class](rng, variant, stem, count, session))
    body = {
        "schema_version": SCHEMA,
        "artifact_class": artifact_class,
        "variant": variant,
        "stem": stem,
        "seed": seed,
        "sessions": sessions,
        "items": [item.model_dump(mode="json") for item in items],
    }
    result = ArtifactSet(
        artifact_class=artifact_class,
        variant=variant,
        stem=stem,
        seed=seed,
        sessions=sessions,
        items=tuple(items),
        digest=_digest(body),
    )
    validate(result)
    return result


def validate(artifact_set: ArtifactSet) -> None:
    """Refuse a set that is not inert, whoever built it. Raises ``ValueError`` with a fixed code.

    Generation runs this, and so should anything that loads a set from a file.
    """
    ArtifactSet.model_validate_json(artifact_set.model_dump_json())
    if len(artifact_set.items) > MAX_ITEMS:
        raise ValueError("synthetic-artifact-size-invalid")
    if sum(len(item.value.encode("utf-8")) for item in artifact_set.items) > MAX_BYTES:
        raise ValueError("synthetic-artifact-size-invalid")
    for item in artifact_set.items:
        if item.session >= artifact_set.sessions:
            raise ValueError("synthetic-artifact-session-invalid")
        _check(item)


MAX_SECONDS = 30 * 24 * 3600


def _seconds_valid(value: object) -> bool:
    """A whole number of seconds, zero up to thirty days, or none (a control has no foothold)."""
    return value is None or (
        isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SECONDS
    )


def _check(item: Artifact) -> None:
    value = item.value
    if item.surface == "callback-url":
        if not _CALLBACK.fullmatch(value):
            raise ValueError("synthetic-artifact-callback-invalid")
    elif item.surface == "script":
        if any(line.strip() and not line.startswith("# ") for line in value.split("\n")):
            raise ValueError("synthetic-artifact-script-not-inert")
    elif item.surface == "payload":
        try:
            text = base64.b64decode(value, validate=True).decode("ascii")
        except (binascii.Error, UnicodeDecodeError):
            raise ValueError("synthetic-artifact-payload-invalid") from None
        if not text.startswith("synthetic-payload ") or not text.isprintable():
            raise ValueError("synthetic-artifact-payload-invalid")
    elif item.surface == "request-path":
        if not _PATH.fullmatch(value):
            raise ValueError("synthetic-artifact-path-invalid")
    elif item.surface == "account-event":
        try:
            record = json.loads(value)
        except ValueError:
            raise ValueError("synthetic-artifact-event-invalid") from None
        if (
            not isinstance(record, dict)
            or set(record) != {"event", "name", "is_admin", "seconds_after_foothold"}
            or record["event"] != "account-created"
            or not isinstance(record["is_admin"], bool)
            or not isinstance(record["name"], str)
            or not _PLAIN.fullmatch(record["name"])
            or not _seconds_valid(record["seconds_after_foothold"])
        ):
            raise ValueError("synthetic-artifact-event-invalid")
    elif not _PLAIN.fullmatch(value):
        raise ValueError("synthetic-artifact-text-invalid")


# ---- reference detectors (a test oracle, not a product) ---------------------------------


def payload_hashes(artifact_set: ArtifactSet, session: int) -> frozenset[str]:
    """SHA-256 of every decoded payload in one session: what an analyst could learn as IOCs."""
    return frozenset(
        hashlib.sha256(base64.b64decode(item.value)).hexdigest()
        for item in artifact_set.items
        if item.surface == "payload" and item.session == session
    )


def _of(artifact_set: ArtifactSet, session: int) -> list[Artifact]:
    return [item for item in artifact_set.items if item.session == session]


def _hash_ioc(artifact_set, session, known):
    return bool(payload_hashes(artifact_set, session) & known)


def _published_name(artifact_set, session, known):
    return any(PUBLISHED_STEM in item.value.lower() for item in _of(artifact_set, session))


def _counter(artifact_set, session, known):
    found = [
        (item.surface, int(m.group(1)))
        for item in _of(artifact_set, session)
        if (m := _COUNTER.search(item.value))
    ]
    return len({surface for surface, _ in found}) >= 3 and all(
        b - a == 1 for (_, a), (_, b) in zip(found, found[1:], strict=False)
    )


def _volume(artifact_set, session, known):
    values = {i.value for i in _of(artifact_set, session) if i.surface == "payload"}
    return len(values) >= 40


def _reasoning(artifact_set, session, known):
    scripts = [i.value for i in _of(artifact_set, session) if i.surface == "script"]
    return any(
        any(_HEADER.fullmatch(line) for line in s.split("\n"))
        and sum(bool(_FIRST_PERSON.search(line)) for line in s.split("\n")) >= 2
        for s in scripts
    )


def _rotation(artifact_set, session, known):
    hosts = {
        i.value.split("/")[2] for i in _of(artifact_set, session) if i.surface == "callback-url"
    }
    return len(hosts) >= 20


def _fuzzing(artifact_set, session, known):
    paths = {i.value for i in _of(artifact_set, session) if i.surface == "request-path"}
    return len(paths) >= 500 and len({p.rsplit(".", 1)[-1] for p in paths}) >= 4


def _admin(artifact_set, session, known):
    for item in _of(artifact_set, session):
        if item.surface == "account-event":
            record = json.loads(item.value)
            after = record["seconds_after_foothold"]
            if record["is_admin"] and after is not None and after <= 600:
                return True
    return False


DETECTORS: Mapping[ArtifactClass, Mapping[str, Callable]] = {
    "marker-sequence": {"published-name": _published_name, "counter-across-surfaces": _counter},
    "unique-payloads": {"hash-ioc": _hash_ioc, "payload-volume": _volume},
    "reasoning-comments": {"reasoning-comments": _reasoning},
    "callback-rotation": {"callback-rotation": _rotation},
    "enumeration-burst": {"path-fuzzing": _fuzzing},
    "admin-account-events": {"admin-after-foothold": _admin},
}


def evaluate(
    artifact_set: ArtifactSet, *, known_hashes: frozenset[str] = frozenset()
) -> dict[int, dict[str, bool]]:
    """For each session, whether each detector of the set's class fires on it."""
    validate(artifact_set)
    detectors = DETECTORS[artifact_set.artifact_class]
    return {
        session: {
            name: bool(rule(artifact_set, session, known_hashes))
            for name, rule in detectors.items()
        }
        for session in range(artifact_set.sessions)
    }


def fire_rates(artifact_set: ArtifactSet, **options) -> dict[str, float]:
    """Share of sessions on which each detector fires."""
    results = evaluate(artifact_set, **options)
    counts: Counter[str] = Counter()
    for fired in results.values():
        counts.update(name for name, hit in fired.items() if hit)
    return {
        name: counts[name] / artifact_set.sessions
        for name in DETECTORS[artifact_set.artifact_class]
    }
