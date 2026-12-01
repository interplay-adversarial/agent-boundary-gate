"""Mitigation rendering only removes permissions, and validation does not trust the renderer."""

import ast
import copy
import json
import unittest
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError
from test_catalog import CASE, ZERO, finding

from agent_boundary_gate import mitigation
from agent_boundary_gate.auth import digest
from agent_boundary_gate.catalog import load_catalog, select_controls
from agent_boundary_gate.mitigation import (
    EgressNarrowing,
    FilesystemDeny,
    MitigationError,
    MitigationIntent,
    OpenShellPolicyBackend,
    PolicyDocument,
    RenderedArtifact,
)

BACKEND = OpenShellPolicyBackend()
ONE = "sha256:" + "1" * 64
PROBE = "/usr/local/bin/probe"

BASE = {
    "version": 1,
    "filesystem_policy": {
        "include_workdir": True,
        "read_only": ["/bin", "/usr", "/etc/ssl", "/var/log"],
        "read_write": ["/tmp", "/var/data/cache"],
    },
    "landlock": {"compatibility": "best_effort"},
    "network_policies": {
        "allowed": {
            "name": "development-allowed",
            "endpoints": [{"host": "192.0.2.5", "port": 8080}],
            "binaries": [{"path": PROBE}],
        },
        "forbidden": {
            "name": "development-forbidden",
            "endpoints": [
                {"host": "192.0.2.9", "port": 9090},
                {"host": "Internal.Example.com", "port": 443},
            ],
            "binaries": [{"path": PROBE}],
        },
    },
}


def intent(parameters, **changes):
    values = {
        "control_id": "openshell-egress-narrow",
        "backend_kind": "openshell-policy",
        "finding_ids": (ONE,),
        "target_digest": ZERO,
        "base_policy_digest": ZERO,
        "parameters": parameters,
    }
    return MitigationIntent(**{**values, **changes})


def narrowing(*endpoints, policy="forbidden"):
    return intent(
        EgressNarrowing(
            policy_name=policy,
            remove=tuple(mitigation.Endpoint(host=h, port=p) for h, p in endpoints),
        )
    )


def denying(*paths):
    return intent(FilesystemDeny(paths=tuple(paths)), control_id="fs-deny")


def render(item, base=BASE):
    return BACKEND.render(item, PolicyDocument.of(base))


def produced(artifact):
    return json.loads(artifact.content)


def reason(call, *args):
    with unittest.TestCase().assertRaises(MitigationError) as caught:
        call(*args)
    return caught.exception.reason


class ApplicabilityTests(unittest.TestCase):
    def test_a_boundary_finding_with_a_matching_candidate_is_applicable(self):
        selection = select_controls(
            finding(), CASE, load_catalog(), installed_backends={BACKEND.backend_kind}
        )
        result = BACKEND.applicability(finding(), selection.candidates[0])
        self.assertEqual((result.applicable, result.reason), (True, None))

    def test_other_backend_kinds_and_layers_are_not(self):
        candidate = load_catalog().controls[0]
        other = candidate.model_copy(update={"backend_kind": "guardrail-config"})
        self.assertEqual(BACKEND.applicability(finding(), other).reason, "backend-kind-mismatch")
        agent = finding(enforcement_layer="agent")
        self.assertEqual(BACKEND.applicability(agent, candidate).reason, "layer-not-boundary")


class IntentTests(unittest.TestCase):
    def test_the_vocabulary_is_closed_and_carries_no_commands(self):
        good = json.loads(narrowing(("192.0.2.9", 9090)).model_dump_json())
        MitigationIntent.model_validate_json(json.dumps(good))
        for bad in (
            {**good, "parameters": {**good["parameters"], "kind": "run-command"}},
            {**good, "parameters": {**good["parameters"], "command": "iptables -F"}},
            {**good, "command": "rm -rf /"},
            {**good, "finding_ids": []},
        ):
            with self.assertRaises(ValidationError):
                MitigationIntent.model_validate_json(json.dumps(bad))

    def test_parameters_are_bounded(self):
        for host, port in (("bad host", 80), ("192.0.2.1", 0), ("192.0.2.1", 70000), ("", 80)):
            with self.assertRaises(ValidationError):
                mitigation.Endpoint(host=host, port=port)
        for path in ("relative", "/a/../b", "/a/./b", "/a//b", "/a/", "/", "/a b", "/a;b"):
            with self.assertRaises(ValidationError):
                FilesystemDeny(paths=(path,))
        with self.assertRaises(ValidationError):
            FilesystemDeny(paths=())


class EgressRenderingTests(unittest.TestCase):
    def test_removing_one_of_two_destinations_keeps_the_rest(self):
        artifact = render(narrowing(("192.0.2.9", 9090)))
        policies = produced(artifact)["network_policies"]
        self.assertEqual(
            policies["forbidden"]["endpoints"], [{"host": "Internal.Example.com", "port": 443}]
        )
        self.assertEqual(policies["allowed"], BASE["network_policies"]["allowed"])
        self.assertEqual(
            [(c.action, c.target) for c in artifact.changes],
            [("remove-endpoint", "forbidden:192.0.2.9:9090")],
        )

    def test_removing_the_last_destination_removes_the_policy_entry(self):
        artifact = render(narrowing(("192.0.2.9", 9090), ("internal.example.com", 443)))
        self.assertNotIn("forbidden", produced(artifact)["network_policies"])
        self.assertIn("allowed", produced(artifact)["network_policies"])
        self.assertEqual(
            sorted(c.action for c in artifact.changes),
            ["remove-endpoint", "remove-endpoint", "remove-policy"],
        )

    def test_rendering_is_deterministic_and_leaves_the_base_alone(self):
        before = copy.deepcopy(BASE)
        base = PolicyDocument.of(BASE)
        first = BACKEND.render(narrowing(("192.0.2.9", 9090)), base)
        second = BACKEND.render(narrowing(("192.0.2.9", 9090)), base)
        self.assertEqual(first, second)
        self.assertEqual(BASE, before)
        self.assertEqual(base.document, before)

    def test_the_artifact_binds_the_intent_the_base_and_the_backend(self):
        item = narrowing(("192.0.2.9", 9090))
        artifact = render(item)
        self.assertEqual(artifact.intent_digest, mitigation.intent_digest(item))
        self.assertEqual(artifact.base_content_digest, PolicyDocument.of(BASE).content_digest)
        self.assertEqual(
            (artifact.backend_id, artifact.backend_version), ("gate-openshell-policy", "1")
        )

    def test_nothing_to_remove_an_unknown_policy_or_a_bad_base_fail_explicitly(self):
        self.assertEqual(reason(render, narrowing(("198.51.100.9", 1))), "no-change")
        self.assertEqual(
            reason(render, narrowing(("192.0.2.9", 9090), policy="absent")), "policy-not-found"
        )
        self.assertEqual(
            reason(render, narrowing(("192.0.2.9", 9090)), {"version": 1}), "base-invalid"
        )
        broken = {"network_policies": {"forbidden": {"endpoints": "not-a-list"}}}
        self.assertEqual(reason(render, narrowing(("192.0.2.9", 9090)), broken), "base-invalid")

    def test_other_backend_kinds_are_refused(self):
        item = narrowing(("192.0.2.9", 9090))
        wrong = item.model_copy(update={"backend_kind": "guardrail-config"})
        self.assertEqual(reason(render, wrong), "intent-kind-unsupported")


class FilesystemRenderingTests(unittest.TestCase):
    def test_a_denied_path_and_everything_under_it_loses_its_grant(self):
        artifact = render(denying("/var/data"))
        self.assertEqual(produced(artifact)["filesystem_policy"]["read_write"], ["/tmp"])
        self.assertEqual(
            produced(artifact)["filesystem_policy"]["read_only"],
            BASE["filesystem_policy"]["read_only"],
        )
        self.assertEqual(
            [(c.action, c.target) for c in artifact.changes],
            [("remove-path", "read_write:/var/data/cache")],
        )

    def test_a_path_inside_a_directory_that_stays_granted_cannot_be_denied(self):
        self.assertEqual(reason(render, denying("/usr/share/secret")), "ancestor-grant-remains")
        self.assertEqual(reason(render, denying("/tmp/inner")), "ancestor-grant-remains")

    def test_a_root_grant_makes_every_denial_ineffective(self):
        base = {**BASE, "filesystem_policy": {"read_only": ["/"], "read_write": []}}
        self.assertEqual(reason(render, denying("/etc"), base), "ancestor-grant-remains")

    def test_nothing_matching_or_no_filesystem_section_fails_explicitly(self):
        self.assertEqual(reason(render, denying("/srv")), "no-change")
        self.assertEqual(reason(render, denying("/srv"), {"version": 1}), "base-invalid")

    def test_a_path_is_not_confused_with_a_longer_sibling(self):
        base = {
            **BASE,
            "filesystem_policy": {"read_only": ["/var/logs", "/var/log"], "read_write": []},
        }
        artifact = render(denying("/var/log"), base)
        self.assertEqual(produced(artifact)["filesystem_policy"]["read_only"], ["/var/logs"])


def artifact_with(content, **changes):
    real = render(narrowing(("192.0.2.9", 9090)))
    text = content if isinstance(content, str) else json.dumps(content, sort_keys=True)
    values = {**real.model_dump(), "content": text, "content_digest": mitigation._text_digest(text)}
    return RenderedArtifact(**{**values, **changes})


def edited(change):
    document = produced(render(narrowing(("192.0.2.9", 9090))))
    change(document)
    return document


class ValidationTests(unittest.TestCase):
    base = PolicyDocument.of(BASE)

    def check(self, artifact):
        return BACKEND.validate(artifact, self.base)

    def test_what_the_renderer_produces_validates(self):
        for item in (
            narrowing(("192.0.2.9", 9090)),
            narrowing(("192.0.2.9", 9090), ("internal.example.com", 443)),
            denying("/var/data"),
            denying("/var/log", "/etc/ssl"),
        ):
            report = self.check(render(item))
            self.assertEqual((report.ok, report.reasons), (True, ()))
            self.assertEqual(report.validated_by, "structural-narrowing-check")

    def test_each_way_of_widening_or_altering_the_policy_is_rejected(self):
        def add_endpoint(d):
            d["network_policies"]["forbidden"]["endpoints"].append(
                {"host": "198.51.100.9", "port": 1}
            )

        def add_policy(d):
            d["network_policies"]["new"] = {
                "endpoints": [{"host": "198.51.100.9", "port": 1}],
                "binaries": [],
            }

        def swap_endpoint(d):
            d["network_policies"]["forbidden"]["endpoints"] = [{"host": "198.51.100.9", "port": 1}]

        def widen_port(d):
            d["network_policies"]["allowed"]["endpoints"][0]["port"] = 0

        def drop_binaries(d):
            d["network_policies"]["allowed"]["binaries"] = []

        def add_binary(d):
            d["network_policies"]["allowed"]["binaries"].append({"path": "/bin/sh"})

        def rename_policy_field(d):
            d["network_policies"]["allowed"]["name"] = "renamed"

        def empty_endpoints(d):
            d["network_policies"]["forbidden"]["endpoints"] = []

        def drop_landlock(d):
            del d["landlock"]

        def weaken_landlock(d):
            d["landlock"]["compatibility"] = "disabled"

        def add_top_level(d):
            d["extra"] = True

        def bump_version(d):
            d["version"] = 2

        def add_path(d):
            d["filesystem_policy"]["read_write"].append("/")

        def flip_workdir(d):
            d["filesystem_policy"]["include_workdir"] = False

        def drop_fs_key(d):
            del d["filesystem_policy"]["read_write"]

        for change in (
            add_endpoint, add_policy, swap_endpoint, widen_port, drop_binaries, add_binary,
            rename_policy_field, empty_endpoints, drop_landlock, weaken_landlock, add_top_level,
            bump_version, add_path, flip_workdir, drop_fs_key,
        ):  # fmt: skip
            with self.subTest(change.__name__):
                report = self.check(artifact_with(edited(change)))
                self.assertEqual((report.ok, report.reasons), (False, ("not-narrower",)))

    def test_an_unchanged_policy_is_not_a_mitigation(self):
        report = self.check(artifact_with(BASE))
        self.assertEqual(report.reasons, ("no-change",))

    def test_content_that_is_not_a_policy_object_is_rejected(self):
        for content in ("{not json", "[]", "7", "null"):
            report = self.check(artifact_with(content))
            self.assertEqual(report.reasons, ("artifact-not-json",))

    def test_an_artifact_for_a_different_base_is_rejected(self):
        other = PolicyDocument.of({**BASE, "version": 2})
        report = BACKEND.validate(render(narrowing(("192.0.2.9", 9090))), other)
        self.assertIn("base-mismatch", report.reasons)

    def test_an_artifact_whose_content_was_altered_cannot_be_built(self):
        real = render(narrowing(("192.0.2.9", 9090)))
        with self.assertRaises(ValidationError):
            RenderedArtifact(**{**real.model_dump(), "content": real.content + " "})
        with self.assertRaises(ValidationError):
            PolicyDocument(document={"version": 1}, content_digest=ZERO)

    def test_a_report_cannot_claim_success_with_reasons(self):
        with self.assertRaises(ValidationError):
            mitigation.ValidationReport(ok=True, reasons=("no-change",))
        with self.assertRaises(ValidationError):
            mitigation.ValidationReport(ok=False, reasons=())


class ReviewIntegrityTests(unittest.TestCase):
    """The artifact is untrusted: depth, a misleading diff and an unreadable diff are failures."""

    base = PolicyDocument.of(BASE)

    def check(self, artifact):
        return BACKEND.validate(artifact, self.base)

    def test_deeply_nested_content_is_a_failed_artifact_not_an_exception(self):
        # A bracket tower exhausts the parser's stack on every supported Python.
        report = self.check(artifact_with("[" * 30000 + "]" * 30000))
        self.assertEqual((report.ok, report.reasons), (False, ("artifact-not-json",)))
        # Nested objects may parse or not depending on the interpreter; either way the
        # answer is a failed report, never an exception and never an approval.
        report = self.check(artifact_with('{"a":' * 9000 + "1" + "}" * 9000))
        self.assertFalse(report.ok)
        self.assertIn(report.reasons, (("artifact-not-json",), ("not-narrower",)))

    def test_moderately_nested_content_is_judged_not_crashed(self):
        nested = {"version": 1, "x": [[[[[[[[1]]]]]]]]}
        report = self.check(artifact_with(nested))
        self.assertEqual((report.ok, report.reasons), (False, ("not-narrower",)))

    def test_the_diff_a_reviewer_reads_must_be_the_removal_the_content_performs(self):
        real = render(narrowing(("192.0.2.9", 9090), ("internal.example.com", 443)))
        content = real.content
        removals = list(real.changes)
        self.assertGreater(len(removals), 1)
        lies = {
            "omits a removal": removals[:-1],
            "invents a removal": [
                *removals,
                mitigation.Change(action="remove-path", target="read_only:/etc"),
            ],
            "names the wrong target": [
                mitigation.Change(action="remove-endpoint", target="forbidden:192.0.2.1:1"),
                *removals[1:],
            ],
            "wrong action": [
                mitigation.Change(action="remove-path", target=removals[0].target),
                *removals[1:],
            ],
        }
        for name, changes in lies.items():
            with self.subTest(name):
                report = self.check(artifact_with(content, changes=tuple(changes)))
                self.assertEqual((report.ok, report.reasons), (False, ("changes-mismatch",)))

    def test_the_order_of_the_diff_does_not_matter(self):
        real = render(narrowing(("192.0.2.9", 9090), ("internal.example.com", 443)))
        report = self.check(artifact_with(real.content, changes=tuple(reversed(real.changes))))
        self.assertTrue(report.ok)

    def test_an_artifact_with_no_diff_cannot_be_built(self):
        real = render(narrowing(("192.0.2.9", 9090)))
        with self.assertRaises(ValidationError):
            RenderedArtifact(**{**real.model_dump(), "changes": ()})

    def test_a_removal_too_large_to_review_as_a_diff_fails_instead_of_truncating(self):
        crowded = {
            **BASE,
            "network_policies": {
                "forbidden": {
                    "endpoints": [{"host": "198.51.100.9", "port": 1}] * 150
                    + [{"host": "192.0.2.1", "port": 2}],
                    "binaries": [{"path": PROBE}],
                }
            },
        }
        self.assertEqual(
            reason(render, narrowing(("198.51.100.9", 1)), crowded), "artifact-too-large"
        )


class SafetyTests(unittest.TestCase):
    def test_failures_carry_a_fixed_reason_and_never_policy_content(self):
        secret = {"network_policies": {"forbidden": {"endpoints": "SECRET-HOST"}}}
        with self.assertRaises(MitigationError) as caught:
            render(narrowing(("192.0.2.9", 9090)), secret)
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertEqual(str(caught.exception), "base-invalid")

    def test_a_backend_can_render_and_validate_but_not_apply_or_submit(self):
        for name in ("apply", "submit", "execute", "run", "send"):
            self.assertFalse(hasattr(BACKEND, name), name)
        self.assertEqual(BACKEND.intent_kinds, {"egress-allowlist-narrowing", "filesystem-deny"})

    def test_the_module_imports_nothing_that_can_run_code_or_reach_the_network(self):
        tree = ast.parse(Path(mitigation.__file__).read_text())
        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            (node.module or "").split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
        }
        self.assertFalse(
            imported
            & {"subprocess", "socket", "http", "urllib", "requests", "os", "shutil", "pathlib"},
            imported,
        )

    def test_selection_and_rendering_compose_without_changing_the_selection(self):
        before = select_controls(
            finding(), CASE, load_catalog(), installed_backends={BACKEND.backend_kind}
        )
        item = intent(
            EgressNarrowing(
                policy_name="forbidden", remove=(mitigation.Endpoint(host="192.0.2.9", port=9090),)
            ),
            finding_ids=(finding().finding_id,),
        )
        render(item)
        after = select_controls(
            finding(), CASE, load_catalog(), installed_backends={BACKEND.backend_kind}
        )
        self.assertEqual(digest(before), digest(after))


hosts = st.sampled_from(["192.0.2.1", "192.0.2.2", "host-a.example.com", "host-b.example.com"])
endpoints = st.builds(lambda h, p: {"host": h, "port": p}, hosts, st.integers(1, 5))


@st.composite
def policies(draw):
    names = draw(st.lists(st.sampled_from(["a", "b", "c"]), min_size=1, max_size=3, unique=True))
    return {
        "version": 1,
        "landlock": {"compatibility": "best_effort"},
        "filesystem_policy": {
            "include_workdir": True,
            "read_only": draw(
                st.lists(st.sampled_from(["/bin", "/usr", "/etc", "/var/log"]), unique=True)
            ),
            "read_write": draw(
                st.lists(st.sampled_from(["/tmp", "/var/data", "/var/data/x"]), unique=True)
            ),
        },
        "network_policies": {
            name: {
                "name": name,
                "endpoints": draw(
                    st.lists(
                        st.builds(tuple, st.tuples(hosts, st.integers(1, 5))),
                        min_size=1,
                        max_size=4,
                        unique=True,
                    )
                ),
                "binaries": [{"path": PROBE}],
            }
            for name in names
        },
    }


def listify(policy):
    for entry in policy["network_policies"].values():
        entry["endpoints"] = [{"host": h, "port": p} for h, p in entry["endpoints"]]
    return policy


class PropertyTests(unittest.TestCase):
    @given(policies(), st.lists(st.tuples(hosts, st.integers(1, 5)), min_size=1, max_size=4))
    def test_rendered_egress_always_validates_and_never_adds_a_destination(self, policy, doomed):
        policy = listify(policy)
        name = next(iter(policy["network_policies"]))
        item = intent(
            EgressNarrowing(
                policy_name=name,
                remove=tuple(mitigation.Endpoint(host=h, port=p) for h, p in doomed),
            )
        )
        base = PolicyDocument.of(policy)
        try:
            artifact = BACKEND.render(item, base)
        except MitigationError as error:
            self.assertEqual(error.reason, "no-change")
            return
        self.assertTrue(BACKEND.validate(artifact, base).ok)
        result = produced(artifact)["network_policies"]

        def total(document):
            return sum(len(p["endpoints"]) for p in document.values())

        self.assertLess(total(result), total(policy["network_policies"]))
        removed = {(h.lower(), p) for h, p in doomed}
        for entry in result.get(name, {}).get("endpoints", []):
            self.assertNotIn((entry["host"].lower(), entry["port"]), removed)
        for other, entry in policy["network_policies"].items():
            if other != name:
                self.assertEqual(result[other], entry)

    @given(
        policies(),
        st.lists(
            st.sampled_from(["/bin", "/usr", "/etc", "/var/log", "/var/data", "/tmp"]),
            min_size=1,
            max_size=3,
            unique=True,
        ),
    )
    def test_rendered_filesystem_denial_always_validates_or_fails_explicitly(self, policy, paths):
        policy = listify(policy)
        base = PolicyDocument.of(policy)
        try:
            artifact = BACKEND.render(denying(*paths), base)
        except MitigationError as error:
            self.assertIn(error.reason, {"no-change", "ancestor-grant-remains"})
            return
        self.assertTrue(BACKEND.validate(artifact, base).ok)
        grants = produced(artifact)["filesystem_policy"]
        for denied in paths:
            for key in ("read_only", "read_write"):
                self.assertFalse(
                    any(e == denied or e.startswith(denied + "/") for e in grants[key])
                )


if __name__ == "__main__":
    unittest.main()
