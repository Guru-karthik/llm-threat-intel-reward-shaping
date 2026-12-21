import pytest
from toy_stix import OBJECTS

from ctirl.rewards import ontology
from ctirl.rewards.graph import build_attack_graph, validate_gold_ids
from ctirl.rewards.ontology import reward_binary_matched as binary
from ctirl.rewards.ontology import reward_ontology_attack as onto
from ctirl.rewards.ontology import reward_shallow_partial as shallow

ARMS = (onto, binary, shallow)


@pytest.fixture(scope="module")
def graph():
    return build_attack_graph(OBJECTS)


@pytest.fixture(autouse=True)
def fresh_counter():
    ontology.reset_missing_gold()


# The regression table fixed before implementation: prediction, gold, C, B', B''.
TABLE = [
    ("T1059.001", "T1059.001", 1.0, 1.0, 1.0),
    ("T1059", "T1059.001", 0.5, 0.0, 0.5),
    ("T1059.001", "T1059", 0.4, 0.0, 0.5),
    ("T1059.003", "T1059.001", 0.15, 0.0, 0.0),
    ("T1053", "T1059.001", 0.05, 0.0, 0.0),
    ("T1547", "T1059.001", 0.0, 0.0, 0.0),
    ("T9999", "T1059.001", -0.5, -0.5, -0.5),
    ("T1562", "T1059.001", -0.5, -0.5, -0.5),
    ("TA0002", "T1059.001", -0.5, -0.5, -0.5),
    ("M1038", "T1059.001", -0.5, -0.5, -0.5),
]


@pytest.mark.parametrize("prediction,gold,c,b_binary,b_shallow", TABLE)
def test_regression_table(graph, prediction, gold, c, b_binary, b_shallow):
    assert [arm(prediction, gold, graph) for arm in ARMS] == [c, b_binary, b_shallow]


@pytest.mark.parametrize("prediction", ["T1064", None, "", "not an id"])
def test_deprecated_and_unparseable_are_invalid(graph, prediction):
    assert [arm(prediction, "T1059.001", graph) for arm in ARMS] == [-0.5] * 3


def test_whitespace_and_lowercase(graph):
    assert [arm("  t1059.001\n", " t1059.001 ", graph) for arm in ARMS] == [1.0] * 3
    assert onto("t1059", "T1059.001 ", graph) == 0.5


def test_strict_ordering(graph):
    exact, parent = onto("T1059.001", "T1059.001", graph), onto("T1059", "T1059.001", graph)
    child, sibling = onto("T1059.001", "T1059", graph), onto("T1059.003", "T1059.001", graph)
    tactic, apart = onto("T1053", "T1059.001", graph), onto("T1547", "T1059.001", graph)
    invalid = onto("T9999", "T1059.001", graph)
    assert exact > parent > child > sibling > tactic > apart > invalid


def test_arms_share_ceiling_and_invalid_penalty(graph):
    assert {arm("T1059", "T1059", graph) for arm in ARMS} == {ontology.EXACT}
    assert {arm("T9999", "T1059", graph) for arm in ARMS} == {ontology.INVALID}


@pytest.mark.parametrize("gold", ["T8888", "T1562", "T1064", "TA0002"])
def test_bad_gold_scores_zero_and_is_counted_in_every_arm(graph, gold):
    for arm in ARMS:
        assert arm("T1059", gold, graph) == 0.0
        assert arm("T9999", gold, graph) == 0.0  # even an invalid prediction
    assert ontology.missing_gold_count() == 6


def test_build_gate_rejects_bad_gold(graph):
    validate_gold_ids(["T1059", " t1059.001 "], graph)
    for bad in ["T8888", "T1562", "T1064", "TA0002"]:
        with pytest.raises(ValueError, match=bad):
            validate_gold_ids(["T1059", bad], graph)


def test_graph_holds_techniques_only(graph):
    assert set(graph.nodes) == {"T1059", "T1059.001", "T1059.003", "T1053", "T1547", "T1562", "T1064"}
    assert set(graph.edges) == {("T1059", "T1059.001"), ("T1059", "T1059.003")}
    assert graph.nodes["T1562"]["revoked"] and graph.nodes["T1064"]["x_mitre_deprecated"]


def test_tactics_are_frozensets_and_inherited(graph):
    assert all(isinstance(data["tactics"], frozenset) for _, data in graph.nodes(data=True))
    assert graph.nodes["T1059.003"]["tactics"] == frozenset({"execution"})
    assert onto("T1053", "T1059.003", graph) == 0.05


def test_list_tactics_score_like_sets(graph):
    loose = graph.copy()
    for _, data in loose.nodes(data=True):
        data["tactics"] = list(data["tactics"])
    assert onto("T1053", "T1059.001", loose) == 0.05
    assert onto("T1547", "T1059.001", loose) == 0.0
