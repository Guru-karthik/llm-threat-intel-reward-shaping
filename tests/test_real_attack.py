"""Sanity checks on the real ATT&CK v17.1 bundle; skipped when the file has not been downloaded."""

from pathlib import Path

import pytest

from ctirl.rewards.graph import load_attack_graph
from ctirl.rewards.ontology import reward_ontology_attack

BUNDLE = Path(__file__).resolve().parents[1] / "data/raw/attack-17.1/enterprise-attack-17.1.json"
pytestmark = pytest.mark.skipif(not BUNDLE.exists(), reason="ATT&CK v17.1 bundle not downloaded")


@pytest.fixture(scope="module")
def graph():
    return load_attack_graph(BUNDLE)


@pytest.mark.parametrize("prediction,gold,expected", [
    ("T1059", "T1059.001", 0.5),
    ("T1059.001", "T1059", 0.4),
    ("T1059.003", "T1059.001", 0.15),
    ("T1053", "T1059.001", 0.05),
    ("T1547", "T1059.001", 0.0),
    ("TA0002", "T1059.001", -0.5),
    ("M1038", "T1059.001", -0.5),
])
def test_real_tiers(graph, prediction, gold, expected):
    assert reward_ontology_attack(prediction, gold, graph) == expected


def test_every_active_subtechnique_has_one_parent_and_tactics(graph):
    for node, data in graph.nodes(data=True):
        if data["revoked"] or data["x_mitre_deprecated"]:
            continue
        assert data["tactics"], node
        assert graph.in_degree(node) == (1 if "." in node else 0), node
