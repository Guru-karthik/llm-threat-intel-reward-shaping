"""CWE graph and ontology tiers, as approved in docs/cwe_reward_proposal.md.

The B' and B'' verifiers in `ontology.py` work on this graph unchanged; only the ontology arm differs,
because CWE has a "shared category" where ATT&CK has a shared tactic.
"""

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import networkx as nx

from ctirl.rewards import ontology
from ctirl.rewards.graph import normalise_id

VIEWS = ("1000", "1003")  # Research Concepts plus the view NVD labels with
CATEGORY_HOPS = 2
_NS = "{http://cwe.mitre.org/cwe-7}"


def build_cwe_graph(root: ET.Element) -> nx.DiGraph:
    """Nodes are non-deprecated weaknesses keyed "CWE-<n>"; edges run parent -> child."""
    weaknesses = {
        f"CWE-{w.get('ID')}": w
        for w in root.iter(f"{_NS}Weakness")
        if w.get("Abstraction") and w.get("Status") not in ("Deprecated", "Obsolete")
    }
    graph = nx.DiGraph()
    graph.add_nodes_from(weaknesses)
    for child, element in weaknesses.items():
        for related in element.iter(f"{_NS}Related_Weakness"):
            parent = f"CWE-{related.get('CWE_ID')}"
            if related.get("Nature") == "ChildOf" and related.get("View_ID") in VIEWS and parent in weaknesses:
                graph.add_edge(parent, child)

    pillars = {node for node, w in weaknesses.items() if w.get("Abstraction") == "Pillar"}
    for node in graph:
        near, frontier = {node}, {node}
        for _ in range(CATEGORY_HOPS):
            frontier = {p for n in frontier for p in graph.predecessors(n)}
            near |= frontier
        graph.nodes[node]["category"] = frozenset(near - pillars)
    return graph


def load_cwe_graph(zip_path: Path) -> nx.DiGraph:
    with zipfile.ZipFile(zip_path) as archive:
        return build_cwe_graph(ET.fromstring(archive.read(archive.namelist()[0])))


def reward_ontology_cwe(prediction_id: str | None, ground_truth_id: str, cwe_graph: nx.DiGraph) -> float:
    prediction, gold = normalise_id(prediction_id), normalise_id(ground_truth_id)
    score = ontology.gate(prediction, gold, cwe_graph)
    if score is not None:
        return score
    if cwe_graph.has_edge(prediction, gold):
        return ontology.PARENT
    if cwe_graph.has_edge(gold, prediction):
        return ontology.CHILD
    if set(cwe_graph.predecessors(prediction)) & set(cwe_graph.predecessors(gold)):
        return ontology.SIBLING
    if cwe_graph.nodes[prediction]["category"] & cwe_graph.nodes[gold]["category"]:
        return ontology.SHARED_CATEGORY
    return ontology.DISCONNECTED
