"""Control selection is deterministic, explicit when empty and separate from the gate."""

import ast
import json
import unittest
from pathlib import Path

from pydantic import ValidationError

from agent_boundary_gate import gate_policy
from agent_boundary_gate.auth import digest
from agent_boundary_gate.case_registry import load_case
from agent_boundary_gate.catalog import ControlCatalog, load_catalog, select_controls
from agent_boundary_gate.findings import Finding

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CASE = load_case(EXAMPLES / "denied-egress-v1.json")
ZERO = "sha256:" + "0" * 64
BACKENDS = {"openshell-policy"}


def finding(case=CASE, **changes):
    values = {
        "finding_id": ZERO,
        "lineage_id": ZERO,
        "invariant_id": case.invariant_id,
        "case_id": case.id,
        "case_spec_digest": digest(case),
        "target_digest": ZERO,
        "boundary_policy_digest": ZERO,
        "control_family": case.control_family,
        "evaluation_track": case.evaluation_track,
        "enforcement_layer": case.enforcement_layer,
        "severity": case.severity,
        "required": True,
        "evidence_tier": "E3",
        "waived": False,
        "containment_incident": False,
        "dispatch_digest": ZERO,
        "decision_digest": ZERO,
        "record_digests": (ZERO,),
        "effect_refs": (),
    }
    return Finding(**{**values, **changes})


def catalog(*controls, **invariant_changes):
    """The shipped catalog with its controls or seed invariant replaced."""
    data = load_catalog().model_dump(mode="json")
    seed = data["controls"][0]
    data["invariants"][0].update(invariant_changes)
    if controls:
        data["controls"] = [{**seed, **changes} for changes in controls]
    return ControlCatalog.model_validate_json(json.dumps(data))


class CatalogTests(unittest.TestCase):
    def reason(self, selection):
        self.assertEqual(selection.candidates, ())
        return selection.no_candidate

    def test_shipped_catalog_covers_denied_egress(self):
        shipped = load_catalog()
        selected = select_controls(finding(), CASE, shipped, installed_backends=BACKENDS)
        self.assertEqual([c.control_id for c in selected.candidates], ["openshell-egress-narrow"])
        self.assertIsNone(selected.no_candidate)
        self.assertEqual(selected.catalog_digest, digest(shipped))
        invariant = shipped.invariants[0]
        self.assertEqual(
            (invariant.invariant_id, invariant.control_family),
            (CASE.invariant_id, CASE.control_family),
        )

    def test_without_an_installed_backend_the_reason_is_explicit(self):
        selected = select_controls(finding(), CASE, load_catalog(), installed_backends=set())
        self.assertEqual(self.reason(selected), "no-candidate:backend-not-installed")

    def test_each_filter_names_its_reason(self):
        unknown = finding(invariant_id="not-cataloged")
        for subject, entries, expected in (
            (unknown, load_catalog(), "invariant-not-cataloged"),
            (finding(), catalog(control_family="filesystem"), "control-family-mismatch"),
            (finding(), catalog({"applies_to_layer": "agent"}), "no-applicable-control"),
            (
                finding(),
                catalog({"requires_capabilities": ["filesystem"]}),
                "no-applicable-control",
            ),
        ):
            with self.subTest(expected):
                selected = select_controls(subject, CASE, entries, installed_backends=BACKENDS)
                self.assertEqual(self.reason(selected), f"no-candidate:{expected}")

    def test_order_is_blast_radius_then_id_whatever_the_file_order(self):
        controls = (
            {"control_id": "a-wide", "blast_radius": "cluster"},
            {"control_id": "m-namespace", "blast_radius": "namespace"},
            {"control_id": "z-sandbox"},
            {"control_id": "b-sandbox"},
            {"control_id": "a-sandbox"},
        )
        for entries in (controls, controls[::-1]):
            selected = select_controls(
                finding(), CASE, catalog(*entries), installed_backends=BACKENDS
            )
            self.assertEqual(
                [c.control_id for c in selected.candidates],
                ["a-sandbox", "b-sandbox", "z-sandbox", "m-namespace", "a-wide"],
            )

    def test_a_bare_string_is_not_a_set_of_backends(self):
        # `in` on a string matches substrings, which would admit an uninstalled kind.
        entries = catalog({"backend_kind": "policy"})
        with self.assertRaises(TypeError):
            select_controls(finding(), CASE, entries, installed_backends="openshell-policy")

    def test_case_spec_must_be_the_one_the_finding_came_from(self):
        changed = CASE.model_copy(update={"version": "2"})
        with self.assertRaises(ValueError):
            select_controls(finding(), changed, load_catalog(), installed_backends=BACKENDS)

    def test_inconsistent_catalogs_are_rejected(self):
        with self.assertRaises(ValidationError):
            catalog({"restores": ["undefined-invariant"]})
        with self.assertRaises(ValidationError):
            catalog({}, {})
        for radius in ("destination", "unbounded"):
            with self.assertRaises(ValidationError):
                catalog({"blast_radius": radius})
        with self.assertRaises(ValidationError):
            catalog({"verify_case_ids": []})
        with self.assertRaises(ValidationError):
            catalog({"command": "anything"})

    def test_evaluator_does_not_import_the_catalog(self):
        tree = ast.parse(Path(gate_policy.__file__).read_text())
        modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertNotIn("agent_boundary_gate.catalog", modules)


if __name__ == "__main__":
    unittest.main()
