"""ATT&CK technique graph built from a STIX 2.1 bundle.

Nodes are techniques and sub-techniques only, keyed by ATT&CK ID. Edges run parent -> child.
Each node carries `tactics` (frozenset[str]), `revoked` and `x_mitre_deprecated`.
"""

import json
import re
from collections.abc import Iterable
from pathlib import Path

import networkx as nx


def normalise_id(taxonomy_id: str | None) -> str:
    """Upper case, no surrounding space, and no leading zeros in a CWE number (CWE-089 is CWE-89)."""
    return re.sub(r"^CWE-0+(?=\d)", "CWE-", (taxonomy_id or "").strip().upper())


def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def build_attack_graph(objects: Iterable[dict]) -> nx.DiGraph:
    objects = list(objects)
    graph = nx.DiGraph()
    by_stix_id: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue  # tactics, mitigations, software and groups are never nodes
        attack_id = _attack_id(obj)
        if attack_id is None:
            raise ValueError(f"attack-pattern without an ATT&CK ID: {obj.get('id')}")
        if graph.has_node(attack_id):
            raise ValueError(f"duplicate ATT&CK ID: {attack_id}")
        phases = obj.get("kill_chain_phases", [])
        graph.add_node(
            attack_id,
            tactics=frozenset(p["phase_name"] for p in phases if p.get("kill_chain_name") == "mitre-attack"),
            revoked=bool(obj.get("revoked", False)),
            x_mitre_deprecated=bool(obj.get("x_mitre_deprecated", False)),
        )
        by_stix_id[obj["id"]] = attack_id

    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "subtechnique-of":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        child, parent = by_stix_id.get(obj["source_ref"]), by_stix_id.get(obj["target_ref"])
        if child and parent:
            graph.add_edge(parent, child)

    for node, data in graph.nodes(data=True):
        if not data["tactics"]:
            data["tactics"] = frozenset().union(*(graph.nodes[p]["tactics"] for p in graph.predecessors(node)))
    return graph


def load_attack_graph(bundle_path: Path) -> nx.DiGraph:
    return build_attack_graph(json.loads(Path(bundle_path).read_text(encoding="utf-8"))["objects"])


def is_active(graph: nx.DiGraph, attack_id: str) -> bool:
    if not graph.has_node(attack_id):
        return False
    node = graph.nodes[attack_id]
    return not (node.get("revoked", False) or node.get("x_mitre_deprecated", False))


def validate_gold_ids(gold_ids: Iterable[str], graph: nx.DiGraph) -> None:
    """Dataset-build gate: fail the build if any gold ID is unknown, revoked or deprecated."""
    misses = sorted({g for g in gold_ids if not is_active(graph, normalise_id(g))})
    if misses:
        raise ValueError(f"{len(misses)} gold IDs are not active taxonomy entries: {misses[:20]}")
