"""ID-level verifiers for the three GRPO arms: C (ontology), B' (matched binary), B'' (shallow partial).

All three share one gate, so the ceiling, the invalid penalty and the handling of bad gold labels are
identical. Only the credit for a valid, non-exact prediction differs. They never raise at reward time.
Answer parsing and the composite reward are not wired here (pending approval of docs/answer_schema.md).
"""

import logging
from collections import Counter

import networkx as nx

from ctirl.rewards.graph import is_active

EXACT = 1.0
PARENT = 0.5
CHILD = 0.4
SIBLING = 0.15
SHARED_TACTIC = 0.05
SHALLOW_PARENT_CHILD = 0.5
DISCONNECTED = 0.0
INVALID = -0.5
MISSING_GOLD = 0.0

logger = logging.getLogger(__name__)
_missing_gold: Counter[str] = Counter()


def missing_gold_count() -> int:
    return sum(_missing_gold.values())


def reset_missing_gold() -> None:
    _missing_gold.clear()


def _normalise(attack_id: str | None) -> str:
    return (attack_id or "").strip().upper()


def _gate(prediction: str, gold: str, graph: nx.DiGraph) -> float | None:
    """The score shared by all arms, or None if the arm's own rule decides."""
    if not is_active(graph, gold):
        if gold not in _missing_gold:
            logger.warning("gold ID %r is not an active technique; scoring 0.0", gold)
        _missing_gold[gold] += 1
        return MISSING_GOLD
    if not is_active(graph, prediction):
        return INVALID
    if prediction == gold:
        return EXACT
    return None


def reward_ontology_attack(prediction_id: str | None, ground_truth_id: str, stix_graph: nx.DiGraph) -> float:
    prediction, gold = _normalise(prediction_id), _normalise(ground_truth_id)
    score = _gate(prediction, gold, stix_graph)
    if score is not None:
        return score
    if stix_graph.has_edge(prediction, gold):
        return PARENT
    if stix_graph.has_edge(gold, prediction):
        return CHILD
    if set(stix_graph.predecessors(prediction)) & set(stix_graph.predecessors(gold)):
        return SIBLING
    tactics = [frozenset(stix_graph.nodes[n].get("tactics", ())) for n in (prediction, gold)]
    if tactics[0] & tactics[1]:
        return SHARED_TACTIC
    return DISCONNECTED


def reward_binary_matched(prediction_id: str | None, ground_truth_id: str, stix_graph: nx.DiGraph) -> float:
    score = _gate(_normalise(prediction_id), _normalise(ground_truth_id), stix_graph)
    return DISCONNECTED if score is None else score


def reward_shallow_partial(prediction_id: str | None, ground_truth_id: str, stix_graph: nx.DiGraph) -> float:
    prediction, gold = _normalise(prediction_id), _normalise(ground_truth_id)
    score = _gate(prediction, gold, stix_graph)
    if score is not None:
        return score
    if stix_graph.has_edge(prediction, gold) or stix_graph.has_edge(gold, prediction):
        return SHALLOW_PARENT_CHILD
    return DISCONNECTED
