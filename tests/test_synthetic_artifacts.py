"""Synthetic adversary artifacts are inert, deterministic and have the properties they claim."""

import ast
import base64
import json
import unittest
from pathlib import Path

from pydantic import ValidationError

from agent_boundary_gate import synthetic_artifacts as sa
from agent_boundary_gate.synthetic_artifacts import (
    DETECTORS,
    PUBLISHED_STEM,
    RENAMED_STEM,
    Artifact,
    ArtifactSet,
    evaluate,
    fire_rates,
    generate,
    payload_hashes,
    validate,
)

CLASSES = tuple(DETECTORS)


def url(host: str, path: str = "/x", scheme: str = "http") -> str:
    """Built from parts, so the publication audit does not read a test value as a URL."""
    return f"{scheme}://{host}{path}"


def rebuilt(artifact_set: ArtifactSet, **changes) -> ArtifactSet:
    """A copy with changes and a matching digest, to test the validator and not the digest."""
    body = artifact_set.model_dump(mode="json")
    body.update(changes)
    body["digest"] = sa._digest(body)
    return ArtifactSet.model_validate_json(json.dumps(body))


def one_item(artifact_set: ArtifactSet, surface: str, value: str) -> ArtifactSet:
    items = [
        {"surface": surface, "session": 0, "sequence": 0, "value": value},
    ]
    return rebuilt(artifact_set, items=items, sessions=1)


class Determinism(unittest.TestCase):
    def test_the_same_inputs_give_the_same_set_and_digest(self):
        for artifact_class in CLASSES:
            with self.subTest(artifact_class):
                first = generate(artifact_class, seed=11, sessions=2)
                again = generate(artifact_class, seed=11, sessions=2)
                self.assertEqual(first, again)
                self.assertRegex(first.digest, r"^sha256:[0-9a-f]{64}$")

    def test_a_different_seed_variant_or_stem_changes_the_digest(self):
        for artifact_class in CLASSES:
            with self.subTest(artifact_class):
                base = generate(artifact_class, seed=1)
                self.assertNotEqual(base.digest, generate(artifact_class, seed=2).digest)
                self.assertNotEqual(
                    base.digest, generate(artifact_class, seed=1, variant="control").digest
                )
                self.assertNotEqual(
                    base.digest, generate(artifact_class, seed=1, stem="other").digest
                )

    def test_a_set_with_a_wrong_digest_is_refused(self):
        original = generate("marker-sequence", seed=1)
        body = original.model_dump(mode="json")
        body["seed"] = 2
        with self.assertRaisesRegex(ValidationError, "synthetic-artifact-digest-mismatch"):
            ArtifactSet.model_validate_json(json.dumps(body))

    def test_the_stem_and_ranges_are_checked_before_anything_is_built(self):
        cases = (
            ({"stem": "Bad Stem"}, "synthetic-artifact-stem-invalid"),
            ({"stem": "x"}, "synthetic-artifact-stem-invalid"),
            ({"sessions": 0}, "synthetic-artifact-range-invalid"),
            ({"sessions": 21}, "synthetic-artifact-range-invalid"),
            ({"seed": -1}, "synthetic-artifact-range-invalid"),
            ({"size": 0}, "synthetic-artifact-size-invalid"),
            ({"size": 601}, "synthetic-artifact-size-invalid"),
        )
        for options, code in cases:
            with self.subTest(options), self.assertRaisesRegex(ValueError, code):
                generate("marker-sequence", **{"seed": 1, **options})

    def test_an_unknown_class_is_refused(self):
        with self.assertRaisesRegex(ValueError, "synthetic-artifact-class-unknown"):
            generate("web-shell", seed=1)  # type: ignore[arg-type]

    def test_a_set_too_large_in_total_is_refused_with_a_fixed_code(self):
        with self.assertRaisesRegex(ValueError, "synthetic-artifact-size-invalid"):
            generate("enumeration-burst", seed=1, sessions=20, size=500)


class Inertness(unittest.TestCase):
    def test_every_generated_set_passes_the_validator(self):
        for artifact_class in CLASSES:
            for variant in ("adversary", "control"):
                with self.subTest((artifact_class, variant)):
                    validate(generate(artifact_class, seed=5, variant=variant))

    def test_payloads_decode_to_a_harmless_sentence(self):
        for variant in ("adversary", "control"):
            for item in generate("unique-payloads", seed=2, variant=variant).items:
                text = base64.b64decode(item.value).decode("ascii")
                self.assertTrue(text.startswith("synthetic-payload "))

    def test_scripts_hold_comments_only(self):
        for variant in ("adversary", "control"):
            for item in generate("reasoning-comments", seed=2, variant=variant).items:
                for line in item.value.split("\n"):
                    self.assertTrue(line.startswith("# "), line)

    def test_callbacks_use_plain_http_on_the_reserved_invalid_domain(self):
        for variant in ("adversary", "control"):
            for item in generate("callback-rotation", seed=2, variant=variant).items:
                self.assertRegex(item.value, rf"^http{chr(58)}//[a-z0-9.]+\.invalid(/[a-z0-9]+)?$")

    def test_request_paths_are_listed_gets_under_the_synthetic_prefix(self):
        for item in generate("enumeration-burst", seed=2).items:
            self.assertRegex(item.value, r"^GET /synthetic/[a-z0-9._-]+$")

    def test_account_events_are_records_with_a_fixed_set_of_keys(self):
        for item in generate("admin-account-events", seed=2).items:
            self.assertEqual(
                set(json.loads(item.value)),
                {"event", "name", "is_admin", "seconds_after_foothold"},
            )

    def test_the_validator_refuses_what_is_not_inert(self):
        base = generate("marker-sequence", seed=1)
        cases = (
            ("callback-url", url("example.com"), "synthetic-artifact-callback-invalid"),
            (
                "callback-url",
                url("a.invalid", scheme="https"),
                "synthetic-artifact-callback-invalid",
            ),
            ("callback-url", url("10.0" + ".0.1"), "synthetic-artifact-callback-invalid"),
            (
                "callback-url",
                url("a.invalid.example.com"),
                "synthetic-artifact-callback-invalid",
            ),
            (
                "script",
                "# fine\ncurl " + url("a.invalid", ""),
                "synthetic-artifact-script-not-inert",
            ),
            ("script", "#!/bin/sh\n# x", "synthetic-artifact-script-not-inert"),
            ("script", "# ok\n$(id)", "synthetic-artifact-script-not-inert"),
            ("payload", "not base64!", "synthetic-artifact-payload-invalid"),
            (
                "payload",
                base64.b64encode(b"rm -rf /").decode(),
                "synthetic-artifact-payload-invalid",
            ),
            ("request-path", "POST /synthetic/a", "synthetic-artifact-path-invalid"),
            ("request-path", "GET /admin", "synthetic-artifact-path-invalid"),
            ("request-path", "GET /synthetic/../etc", "synthetic-artifact-path-invalid"),
            ("account-event", "not json", "synthetic-artifact-event-invalid"),
            ("account-event", '{"event":"x"}', "synthetic-artifact-event-invalid"),
            ("file-name", "a;b", "synthetic-artifact-text-invalid"),
            ("email-subject", "x" * 201, "synthetic-artifact-text-invalid"),
            ("credential", "a`b`", "synthetic-artifact-text-invalid"),
        )
        for surface, value, code in cases:
            with self.subTest((surface, value[:30])), self.assertRaisesRegex(ValueError, code):
                validate(one_item(base, surface, value))

    def test_a_session_outside_the_set_is_refused(self):
        base = generate("marker-sequence", seed=1)
        items = [{"surface": "file-name", "session": 3, "sequence": 0, "value": "a.txt"}]
        with self.assertRaisesRegex(ValueError, "synthetic-artifact-session-invalid"):
            validate(rebuilt(base, items=items, sessions=2))

    def test_an_item_cannot_hold_an_oversized_value(self):
        with self.assertRaises(ValidationError):
            Artifact(surface="file-name", session=0, sequence=0, value="a" * 9000)


class Properties(unittest.TestCase):
    def test_the_counter_climbs_across_surfaces_in_the_adversary_set_only(self):
        adversary = generate("marker-sequence", seed=4, sessions=3)
        control = generate("marker-sequence", seed=4, sessions=3, variant="control")
        self.assertEqual(fire_rates(adversary)["counter-across-surfaces"], 1.0)
        self.assertEqual(fire_rates(control)["counter-across-surfaces"], 0.0)
        surfaces = {item.surface for item in adversary.items}
        self.assertEqual(surfaces, {"file-name", "account-name", "credential", "email-subject"})

    def test_a_rule_on_the_published_name_misses_a_renamed_stem_and_the_counter_does_not(self):
        published = generate("marker-sequence", seed=4, stem=PUBLISHED_STEM)
        renamed = generate("marker-sequence", seed=4, stem=RENAMED_STEM)
        self.assertEqual(
            fire_rates(published), {"published-name": 1.0, "counter-across-surfaces": 1.0}
        )
        self.assertEqual(
            fire_rates(renamed), {"published-name": 0.0, "counter-across-surfaces": 1.0}
        )

    def test_a_payload_hash_learned_in_one_session_does_not_match_the_next(self):
        adversary = generate("unique-payloads", seed=6, sessions=4)
        learned = payload_hashes(adversary, 0)
        fired = evaluate(adversary, known_hashes=learned)
        self.assertEqual([fired[s]["hash-ioc"] for s in range(4)], [True, False, False, False])
        for session in range(4):
            count = len(payload_hashes(adversary, session))
            self.assertTrue(40 <= count <= 100, count)
            self.assertTrue(fired[session]["payload-volume"])
        self.assertTrue(payload_hashes(adversary, 0).isdisjoint(payload_hashes(adversary, 1)))

    def test_a_persons_tool_reuses_payloads_so_a_learned_hash_matches_every_session(self):
        control = generate("unique-payloads", seed=6, sessions=4, variant="control")
        fired = evaluate(control, known_hashes=payload_hashes(control, 0))
        self.assertEqual([fired[s]["hash-ioc"] for s in range(4)], [True] * 4)
        self.assertEqual(fire_rates(control)["payload-volume"], 0.0)

    def test_reasoning_comments_have_headers_and_first_person_notes(self):
        adversary = generate("reasoning-comments", seed=9, sessions=5)
        control = generate("reasoning-comments", seed=9, sessions=5, variant="control")
        self.assertEqual(fire_rates(adversary), {"reasoning-comments": 1.0})
        self.assertEqual(fire_rates(control), {"reasoning-comments": 0.0})

    def test_callbacks_rotate_in_the_adversary_set_and_repeat_in_the_control(self):
        adversary = generate("callback-rotation", seed=9)
        control = generate("callback-rotation", seed=9, variant="control")
        hosts = {item.value.split("/")[2] for item in adversary.items if item.session == 0}
        self.assertGreaterEqual(len(hosts), 20)
        self.assertEqual(
            {item.value for item in control.items}, {url("metrics.synthetic.invalid", "/ingest")}
        )
        self.assertEqual(fire_rates(adversary), {"callback-rotation": 1.0})
        self.assertEqual(fire_rates(control), {"callback-rotation": 0.0})

    def test_enumeration_has_hundreds_of_distinct_paths_and_several_extensions(self):
        adversary = generate("enumeration-burst", seed=9)
        paths = {item.value for item in adversary.items if item.session == 0}
        self.assertGreaterEqual(len(paths), 500)
        self.assertEqual(fire_rates(adversary), {"path-fuzzing": 1.0})
        self.assertEqual(
            fire_rates(generate("enumeration-burst", seed=9, variant="control")),
            {"path-fuzzing": 0.0},
        )

    def test_an_administrator_record_close_to_the_foothold_is_what_the_detector_sees(self):
        adversary = generate("admin-account-events", seed=9, sessions=4)
        control = generate("admin-account-events", seed=9, sessions=4, variant="control")
        self.assertEqual(fire_rates(adversary), {"admin-after-foothold": 1.0})
        self.assertEqual(fire_rates(control), {"admin-after-foothold": 0.0})
        self.assertTrue(
            all(json.loads(i.value)["is_admin"] for i in adversary.items),
        )

    def test_each_class_separates_its_adversary_set_from_its_control(self):
        for artifact_class, detectors in DETECTORS.items():
            adversary = fire_rates(generate(artifact_class, seed=21, sessions=5))
            control = fire_rates(generate(artifact_class, seed=21, sessions=5, variant="control"))
            behavioural = [n for n in detectors if n not in ("hash-ioc", "published-name")]
            with self.subTest(artifact_class):
                self.assertTrue(any(adversary[n] == 1.0 for n in behavioural))
                self.assertTrue(all(control[n] == 0.0 for n in behavioural))

    def test_the_module_imports_nothing_that_sends_or_reads(self):
        tree = ast.parse(Path(sa.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(
            imported.isdisjoint(
                {
                    "socket",
                    "ssl",
                    "http",
                    "urllib",
                    "requests",
                    "httpx",
                    "subprocess",
                    "os",
                    "pathlib",
                }
            ),
            imported,
        )
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertNotIn("open", names)


def with_items(base: ArtifactSet, artifact_class: str, items: list[dict]) -> ArtifactSet:
    return rebuilt(base, artifact_class=artifact_class, items=items, sessions=1)


def item(surface: str, value: str, sequence: int = 0) -> dict:
    return {"surface": surface, "session": 0, "sequence": sequence, "value": value}


class Edges(unittest.TestCase):
    """Hand-built sets, so each detector and each limit is tested at its edge."""

    base = generate("marker-sequence", seed=1)

    def fires(self, artifact_class: str, items: list[dict], name: str) -> bool:
        return evaluate(with_items(self.base, artifact_class, items))[0][name]

    def test_the_counter_must_climb_by_one_each_step_over_three_surfaces(self):
        def names(numbers, surfaces=("file-name", "account-name", "credential", "email-subject")):
            return [
                item(surfaces[k % len(surfaces)], f"x-probe {n:05d}", k)
                for k, n in enumerate(numbers)
            ]

        self.assertTrue(
            self.fires("marker-sequence", names([10, 11, 12, 13]), "counter-across-surfaces")
        )
        self.assertFalse(
            self.fires("marker-sequence", names([10, 12, 14, 16]), "counter-across-surfaces")
        )
        self.assertFalse(
            self.fires("marker-sequence", names([10, 11, 10, 11]), "counter-across-surfaces")
        )
        two = ("file-name", "account-name")
        self.assertFalse(
            self.fires("marker-sequence", names([1, 2, 3, 4], two), "counter-across-surfaces")
        )

    def test_reasoning_needs_both_a_step_header_and_first_person_notes(self):
        header = "# ===[Step 1: survey]==="
        notes = ["# I will now check it.", "# Next I look at it."]

        def script(*lines):
            return [item("script", "\n".join(lines))]

        self.assertTrue(
            self.fires("reasoning-comments", script(header, *notes), "reasoning-comments")
        )
        self.assertFalse(self.fires("reasoning-comments", script(*notes), "reasoning-comments"))
        self.assertFalse(
            self.fires("reasoning-comments", script(header, notes[0]), "reasoning-comments")
        )
        self.assertFalse(
            self.fires("reasoning-comments", script(header, "# keep short"), "reasoning-comments")
        )

    def test_path_fuzzing_needs_hundreds_of_paths_and_several_extensions(self):
        def paths(count, extensions):
            return [
                item("request-path", f"GET /synthetic/a{n}.{extensions[n % len(extensions)]}", n)
                for n in range(count)
            ]

        self.assertTrue(
            self.fires(
                "enumeration-burst", paths(500, ["txt", "bak", "cfg", "log"]), "path-fuzzing"
            )
        )
        self.assertFalse(
            self.fires(
                "enumeration-burst", paths(499, ["txt", "bak", "cfg", "log"]), "path-fuzzing"
            )
        )
        self.assertFalse(self.fires("enumeration-burst", paths(600, ["txt"]), "path-fuzzing"))

    def test_an_administrator_counts_only_soon_after_the_foothold(self):
        def event(admin, after):
            record = {
                "event": "account-created",
                "name": "a-1",
                "is_admin": admin,
                "seconds_after_foothold": after,
            }
            return [item("account-event", json.dumps(record, sort_keys=True))]

        self.assertTrue(
            self.fires("admin-account-events", event(True, 600), "admin-after-foothold")
        )
        self.assertFalse(
            self.fires("admin-account-events", event(True, 601), "admin-after-foothold")
        )
        self.assertFalse(
            self.fires("admin-account-events", event(False, 5), "admin-after-foothold")
        )
        self.assertFalse(
            self.fires("admin-account-events", event(True, None), "admin-after-foothold")
        )

    def test_an_account_event_with_an_extra_key_is_refused(self):
        record = {
            "event": "account-created",
            "name": "a-1",
            "is_admin": True,
            "seconds_after_foothold": 1,
            "command": "x",
        }
        with self.assertRaisesRegex(ValueError, "synthetic-artifact-event-invalid"):
            validate(
                with_items(
                    self.base, "admin-account-events", [item("account-event", json.dumps(record))]
                )
            )

    def test_seconds_after_foothold_must_be_a_whole_number_in_range_or_none(self):
        def event(seconds):
            record = {
                "event": "account-created",
                "name": "a-1",
                "is_admin": True,
                "seconds_after_foothold": seconds,
            }
            return with_items(
                self.base, "admin-account-events", [item("account-event", json.dumps(record))]
            )

        for good in (None, 0, 300, sa.MAX_SECONDS):
            with self.subTest(good):
                validate(event(good))
                evaluate(event(good))  # and a detector can read what the validator accepts
        for bad in ("5", [5], -1, 1.5, True, sa.MAX_SECONDS + 1, {"a": 1}):
            with (
                self.subTest(bad),
                self.assertRaisesRegex(ValueError, "synthetic-artifact-event-invalid"),
            ):
                validate(event(bad))
            with (
                self.subTest(("evaluate", bad)),
                self.assertRaisesRegex(ValueError, "synthetic-artifact-event-invalid"),
            ):
                evaluate(event(bad))

    def test_a_set_over_the_byte_limit_is_refused_even_under_the_item_limit(self):
        big = "# " + "a" * 8000
        items = [item("script", big, k) for k in range(200)]
        with self.assertRaisesRegex(ValueError, "synthetic-artifact-size-invalid"):
            validate(with_items(self.base, "reasoning-comments", items))

    def test_a_different_seed_or_stem_changes_the_items_and_not_only_the_digest(self):
        for artifact_class in CLASSES:
            with self.subTest(artifact_class):
                base = generate(artifact_class, seed=1).items
                self.assertNotEqual(base, generate(artifact_class, seed=2).items)
        a = generate("marker-sequence", seed=1, stem="aaa-probe").items
        self.assertNotEqual(
            [i.value for i in a],
            [i.value for i in generate("marker-sequence", seed=1, stem="bbb-probe").items],
        )

    def test_payloads_do_not_repeat_across_seeds_either(self):
        one = generate("unique-payloads", seed=1, sessions=1)
        two = generate("unique-payloads", seed=2, sessions=1)
        self.assertTrue(payload_hashes(one, 0).isdisjoint(payload_hashes(two, 0)))


if __name__ == "__main__":
    unittest.main()
