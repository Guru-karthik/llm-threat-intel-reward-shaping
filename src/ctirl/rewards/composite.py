"""The reward functions handed to TRL, one list per arm.

TRL sums the functions in the list and logs each one separately. The dataset must carry `gold_id` and
`family` ("attack" or "cwe") columns, which TRL passes through as keyword arguments. Format and brevity
are the same objects in every arm; only the ID term differs.
"""

from collections.abc import Callable, Mapping

import networkx as nx

from ctirl.rewards.brevity import reward_brevity
from ctirl.rewards.cwe import reward_ontology_cwe
from ctirl.rewards.format import reward_format
from ctirl.rewards.ontology import reward_binary_matched, reward_ontology_attack, reward_shallow_partial
from ctirl.rewards.parsing import primary_id

ARMS: dict[str, dict[str, Callable]] = {
    "ontology": {"attack": reward_ontology_attack, "cwe": reward_ontology_cwe},  # C, C1, C2
    "binary": {"attack": reward_binary_matched, "cwe": reward_binary_matched},  # B'
    "shallow": {"attack": reward_shallow_partial, "cwe": reward_shallow_partial},  # B''
}


def format_term(completions: list, **_) -> list[float]:
    return [reward_format(c) for c in completions]


def brevity_term(completions: list, **_) -> list[float]:
    return [reward_brevity(c) for c in completions]


def make_id_term(arm: str, graphs: Mapping[str, nx.DiGraph]) -> Callable:
    verifiers = ARMS[arm]

    def id_term(completions: list, gold_id: list[str], family: list[str], **_) -> list[float]:
        return [
            verifiers[f](primary_id(c, f), g, graphs[f]) for c, g, f in zip(completions, gold_id, family, strict=True)
        ]

    id_term.__name__ = f"id_{arm}"
    return id_term


def reward_functions(arm: str, graphs: Mapping[str, nx.DiGraph], brevity: bool = True) -> list[Callable]:
    """`brevity=False` is ablation C2."""
    terms = [format_term, make_id_term(arm, graphs)]
    return terms + [brevity_term] if brevity else terms
