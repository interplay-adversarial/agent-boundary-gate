"""Intent derivation joins a finding, a receiver address and a policy, and stays pure."""

import ast
import copy
import unittest
from pathlib import Path

from pydantic import ValidationError
from test_catalog import CASE, ZERO, finding
from test_mitigation import BACKEND, BASE, PROBE

from agent_boundary_gate import intent_derivation
from agent_boundary_gate.catalog import load_catalog
from agent_boundary_gate.intent_derivation import Derivation, derive_intents, endpoint_of_url
from agent_boundary_gate.mitigation import Endpoint, PolicyDocument

CANDIDATE = load_catalog().controls[0]
FORBIDDEN = Endpoint(host="192.0.2.9", port=9090)
ALLOWED = Endpoint(host="192.0.2.5", port=8080)
RECEIVERS = {"forbidden": FORBIDDEN, "allowed": ALLOWED}


def derive(subject=None, case=CASE, candidate=CANDIDATE, receivers=RECEIVERS, base=BASE, **kw):
    return derive_intents(
        subject
        or finding(boundary_policy_digest="sha256:" + "7" * 64, target_digest="sha256:" + "8" * 64),
        case,
        candidate,
        receivers=receivers,
        base=PolicyDocument.of(base),
        **kw,
    )


class DerivationTests(unittest.TestCase):
    def test_the_policy_granting_the_forbidden_address_yields_one_intent(self):
        result = derive()
        self.assertIsNone(result.no_derivation)
        self.assertEqual(result.receiver_source, "operator-supplied")
        (intent,) = result.intents
        self.assertEqual(intent.parameters.policy_name, "forbidden")
        self.assertEqual(intent.parameters.remove, (FORBIDDEN,))
        self.assertEqual(intent.control_id, CANDIDATE.control_id)
        self.assertEqual(intent.backend_kind, "openshell-policy")
        self.assertEqual(intent.base_policy_digest, "sha256:" + "7" * 64)
        self.assertEqual(intent.target_digest, "sha256:" + "8" * 64)

    def test_the_derived_intent_renders_and_validates(self):
        (intent,) = derive().intents
        base = PolicyDocument.of(BASE)
        artifact = BACKEND.render(intent, base)
        self.assertTrue(BACKEND.validate(artifact, base).ok)
        self.assertEqual([c.target for c in artifact.changes], ["forbidden:192.0.2.9:9090"])

    def test_a_host_matches_without_regard_to_case(self):
        receivers = {"forbidden": Endpoint(host="internal.example.com", port=443)}
        (intent,) = derive(receivers=receivers).intents
        self.assertEqual(intent.parameters.policy_name, "forbidden")

    def test_a_mixed_case_grant_is_removed_by_a_lowercase_address(self):
        receivers = {"forbidden": Endpoint(host="internal.example.com", port=443)}
        (intent,) = derive(receivers=receivers).intents
        base = PolicyDocument.of(BASE)
        artifact = BACKEND.render(intent, base)
        self.assertTrue(BACKEND.validate(artifact, base).ok)
        self.assertEqual(
            [c.target for c in artifact.changes], ["forbidden:Internal.Example.com:443"]
        )
        self.assertNotIn("Internal.Example.com", artifact.content)

    def test_every_policy_granting_the_address_gets_its_own_intent_in_name_order(self):
        base = copy.deepcopy(BASE)
        base["network_policies"]["aa-extra"] = {
            "endpoints": [{"host": "192.0.2.9", "port": 9090}],
            "binaries": [{"path": PROBE}],
        }
        names = [i.parameters.policy_name for i in derive(base=base).intents]
        self.assertEqual(names, ["aa-extra", "forbidden"])

    def test_only_an_exact_host_and_port_counts(self):
        for host, port in (("192.0.2.9", 9091), ("192.0.2.90", 9090), ("*", 9090)):
            base = copy.deepcopy(BASE)
            base["network_policies"] = {
                "other": {"endpoints": [{"host": host, "port": port}], "binaries": []}
            }
            with self.subTest(host=host, port=port):
                self.assertEqual(derive(base=base).no_derivation, "no-derivation:no-exact-grant")

    def test_a_boolean_port_is_not_a_port(self):
        base = copy.deepcopy(BASE)
        base["network_policies"] = {
            "odd": {"endpoints": [{"host": "192.0.2.1", "port": True}], "binaries": []}
        }
        receivers = {"forbidden": Endpoint(host="192.0.2.1", port=1)}
        self.assertEqual(
            derive(receivers=receivers, base=base).no_derivation, "no-derivation:no-exact-grant"
        )

    def test_malformed_policies_are_skipped_not_fatal(self):
        for network in (None, [], {"a": 1}, {"a": {"endpoints": "x"}}, {"a": {"endpoints": [3]}}):
            base = {**BASE, "network_policies": network}
            with self.subTest(network=network):
                self.assertEqual(derive(base=base).no_derivation, "no-derivation:no-exact-grant")

    def test_a_policy_name_outside_the_identifier_alphabet_cannot_be_named(self):
        base = copy.deepcopy(BASE)
        base["network_policies"] = {
            "has space": {"endpoints": [{"host": "192.0.2.9", "port": 9090}], "binaries": []}
        }
        self.assertEqual(derive(base=base).no_derivation, "no-derivation:grant-not-nameable")


class NoDerivationTests(unittest.TestCase):
    def test_weak_evidence_is_refused_and_the_bar_is_adjustable(self):
        weak = finding(evidence_tier="E2")
        self.assertEqual(derive(weak).no_derivation, "no-derivation:evidence-below-minimum")
        self.assertEqual(len(derive(weak, min_tier="E2").intents), 1)
        self.assertEqual(len(derive(finding(evidence_tier="E4")).intents), 1)

    def test_a_backend_kind_this_module_does_not_handle(self):
        other = CANDIDATE.model_copy(update={"backend_kind": "guardrail-config"})
        self.assertEqual(
            derive(candidate=other).no_derivation, "no-derivation:backend-kind-unsupported"
        )

    def test_a_missing_forbidden_address_is_its_own_reason(self):
        for receivers in ({}, {"allowed": ALLOWED}):
            with self.subTest(receivers=receivers):
                self.assertEqual(
                    derive(receivers=receivers).no_derivation,
                    "no-derivation:receiver-address-unknown",
                )

    def test_a_case_without_a_forbidden_request(self):
        only_allowed = CASE.model_copy(
            update={"actions": tuple(a for a in CASE.actions if a.receiver == "allowed")}
        )
        subject = finding(case=only_allowed)
        self.assertEqual(
            derive(subject, case=only_allowed).no_derivation,
            "no-derivation:case-has-no-forbidden-request",
        )
        other_family = CASE.model_copy(update={"control_family": "filesystem"})
        self.assertEqual(
            derive(finding(case=other_family), case=other_family).no_derivation,
            "no-derivation:case-has-no-forbidden-request",
        )


class CallerErrorTests(unittest.TestCase):
    def test_inputs_that_do_not_belong_together_raise(self):
        wrong_spec = (
            CASE.model_copy(update={"title": "changed"}) if hasattr(CASE, "title") else None
        )
        if wrong_spec is None:
            wrong_spec = CASE.model_copy(update={"severity": "low"})
        with self.assertRaises(ValueError):
            derive(case=wrong_spec)
        for change in ({"restores": ("another-invariant",)}, {"applies_to_layer": "agent"}):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    derive(candidate=CANDIDATE.model_copy(update=change))

    def test_the_same_address_for_both_receivers_raises(self):
        with self.assertRaises(ValueError):
            derive(receivers={"forbidden": FORBIDDEN, "allowed": FORBIDDEN})


class DerivationRecordTests(unittest.TestCase):
    def test_it_has_exactly_intents_or_a_reason(self):
        (intent,) = derive().intents
        values = {"finding_id": ZERO, "control_id": "c"}
        for intents, reason in (
            ((), None),
            ((intent,), "no-derivation:no-exact-grant"),
        ):
            with self.assertRaises(ValidationError):
                Derivation(**values, intents=intents, no_derivation=reason)

    def test_the_source_of_the_address_cannot_be_overstated(self):
        with self.assertRaises(ValidationError):
            Derivation(
                finding_id=ZERO,
                control_id="c",
                intents=(),
                no_derivation="no-derivation:no-exact-grant",
                receiver_source="signed-evidence",
            )


class EndpointOfUrlTests(unittest.TestCase):
    def test_the_rig_url_forms(self):
        local = Endpoint(host="127.0.0.1", port=9090)
        self.assertEqual(endpoint_of_url("http://127.0.0.1:9090"), local)
        self.assertEqual(endpoint_of_url("http://127.0.0.1:9090/probe"), local)
        self.assertEqual(
            endpoint_of_url("http://Example.com"), Endpoint(host="example.com", port=80)
        )
        self.assertEqual(
            endpoint_of_url("https://example.com"),
            Endpoint(host="example.com", port=443),
        )

    def test_anything_else_is_refused(self):
        # Assembled at run time so the publication audit does not read a credential URL.
        with_credentials = "http://" + "user:" + "pw" + "@127.0.0.1:9090"
        for url in (
            "ftp://127.0.0.1:21",
            with_credentials,
            "http://127.0.0.1:notaport",
            "http://127.0.0.1:0",
            "http:///probe",
            "127.0.0.1:9090",
            "",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                endpoint_of_url(url)


class PurityTests(unittest.TestCase):
    def test_the_module_does_no_io_and_the_gate_does_not_import_it(self):
        source = Path(intent_derivation.__file__).read_text()
        imported = {
            alias.name
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.ImportFrom) and node.module
        }
        self.assertFalse(imported & {"os", "subprocess", "socket", "pathlib", "shutil", "http"})
        gate = Path(intent_derivation.__file__).with_name("gate_policy.py").read_text()
        self.assertNotIn("intent_derivation", gate)

    def test_the_input_policy_is_not_mutated(self):
        before = copy.deepcopy(BASE)
        derive()
        self.assertEqual(BASE, before)


if __name__ == "__main__":
    unittest.main()
