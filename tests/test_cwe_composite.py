from pathlib import Path

import pytest
from toy_stix import OBJECTS

from ctirl.rewards import ontology
from ctirl.rewards.composite import ARMS, reward_functions
from ctirl.rewards.cwe import build_cwe_graph, load_cwe_graph, reward_ontology_cwe
from ctirl.rewards.graph import build_attack_graph, validate_gold_ids
from ctirl.rewards.ontology import reward_binary_matched as binary
from ctirl.rewards.ontology import reward_shallow_partial as shallow
from ctirl.rewards.parsing import eval_prediction, primary_id

RELEASE = Path(__file__).resolve().parents[1] / "data/raw/cwe-4.17/cwec_v4.17.xml.zip"


def toy_cwe():
    """Pillar 1 > 10 > {20 > {30 > 40, 31}, 21 > 32}; pillar 1 > 11 > 22; 99 deprecated; 50 apart."""
    import xml.etree.ElementTree as ET

    spec = {1: ("Pillar", []), 10: ("Class", [1]), 11: ("Class", [1]), 20: ("Class", [10]), 21: ("Class", [10]),
            22: ("Base", [11]), 30: ("Base", [20]), 31: ("Base", [20]), 32: ("Base", [21]), 40: ("Variant", [30]),
            50: ("Base", [])}
    ns = "{http://cwe.mitre.org/cwe-7}"
    root = ET.Element(f"{ns}Weakness_Catalog")
    for ident, (abstraction, parents) in spec.items():
        weakness = ET.SubElement(root, f"{ns}Weakness", ID=str(ident), Abstraction=abstraction, Status="Draft")
        for parent in parents:
            ET.SubElement(weakness, f"{ns}Related_Weakness", Nature="ChildOf", CWE_ID=str(parent), View_ID="1000")
    ET.SubElement(root, f"{ns}Weakness", ID="99", Abstraction="Base", Status="Deprecated")
    return build_cwe_graph(root)


@pytest.fixture(scope="module")
def cwe():
    return toy_cwe()


# prediction, C, B', B'' against gold CWE-30
@pytest.mark.parametrize("prediction,c,b_binary,b_shallow", [
    ("CWE-30", 1.0, 1.0, 1.0),
    ("CWE-030", 1.0, 1.0, 1.0),
    ("CWE-20", 0.5, 0.0, 0.5),
    ("CWE-40", 0.4, 0.0, 0.5),
    ("CWE-31", 0.15, 0.0, 0.0),
    ("CWE-10", 0.05, 0.0, 0.0),  # grandparent
    ("CWE-21", 0.05, 0.0, 0.0),  # shares a grandparent
    ("CWE-22", 0.0, 0.0, 0.0),  # only the pillar in common
    ("CWE-50", 0.0, 0.0, 0.0),
    ("CWE-99", -0.5, -0.5, -0.5),
    ("CWE-12345", -0.5, -0.5, -0.5),
    (None, -0.5, -0.5, -0.5),
])
def test_cwe_tiers(cwe, prediction, c, b_binary, b_shallow):
    arms = (reward_ontology_cwe, binary, shallow)
    assert [arm(prediction, "CWE-30", cwe) for arm in arms] == [c, b_binary, b_shallow]


def test_cwe_gold_gate(cwe):
    ontology.reset_missing_gold()
    assert reward_ontology_cwe("CWE-30", "CWE-99", cwe) == 0.0
    assert ontology.missing_gold_count() == 1
    validate_gold_ids(["CWE-030"], cwe)
    with pytest.raises(ValueError, match="CWE-99"):
        validate_gold_ids(["CWE-99"], cwe)


def done(answer: str) -> str:
    return f"<think>x</think><answer>{answer}</answer>"


@pytest.mark.parametrize("arm", list(ARMS))
def test_composite_as_trl_calls_it(cwe, arm):
    graphs = {"attack": build_attack_graph(OBJECTS), "cwe": cwe}
    completions = [done("T1059"), done("CWE-20"), "<think>cut off"]
    columns = {"gold_id": ["T1059.001", "CWE-30", "CWE-30"], "family": ["attack", "cwe", "cwe"]}
    terms = reward_functions(arm, graphs)
    assert [t.__name__ for t in terms] == ["format_term", f"id_{arm}", "brevity_term"]
    per_term = [t(prompts=None, completions=completions, completion_ids=None, trainer_state=None, **columns)
                for t in terms]
    partial = 0.0 if arm == "binary" else 0.5
    assert per_term == [[0.5, 0.5, -0.5], [partial, partial, -0.5], [0.0, 0.0, 0.0]]
    assert len(reward_functions(arm, graphs, brevity=False)) == 2


@pytest.mark.parametrize("completion,expected", [
    (done("T1059"), "T1059"),
    (done("none") + " T1003", None),  # an answer block is taken at its word
    ("<think>T1003</think> It is T1001, or rather T1059.", "T1059"),
    ("<think>a</think><answer>T1003</answer><answer>T1059</answer>", "T1059"),
    ("<think>T1059 and then cut off", None),
    ("T1059", None),
])
def test_eval_parser(completion, expected):
    assert eval_prediction(completion, "attack") == expected


def test_training_parser_stays_strict():
    assert primary_id("<think>a</think> T1059", "attack") is None


@pytest.mark.skipif(not RELEASE.exists(), reason="CWE 4.17 not downloaded")
@pytest.mark.parametrize("prediction,expected", [
    ("CWE-943", 0.5), ("CWE-74", 0.5), ("CWE-564", 0.4), ("CWE-78", 0.15), ("CWE-79", 0.15),
    ("CWE-707", 0.0), ("CWE-20", 0.0), ("CWE-787", 0.0), ("CWE-264", -0.5),
])
def test_proposal_examples_on_the_real_release(prediction, expected):
    assert reward_ontology_cwe(prediction, "CWE-89", load_cwe_graph(RELEASE)) == expected
