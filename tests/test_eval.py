import pytest

from ctirl.eval import scoring
from ctirl.eval.score_task import score
from ctirl.eval.stats import paired_bootstrap
from ctirl.eval.tasks import balanced_sample


def after(text: str) -> str:
    return f"<think>reasoning about T1003 and CWE-1 and option C</think>\n\n{text}"


@pytest.mark.parametrize("text,expected", [
    ("B", "B"), ("The answer is B.", "B"), ("**B**", "B"), ("Answer: (B)", "B"), ("B) Execution Prevention", "B"),
    ("<answer>D</answer>", "D"), ("A process was started.", None), ("I am not sure", None),
])
def test_letter(text, expected):
    assert scoring.predict_letter(after(text), "ABCD") == expected


def test_nothing_is_predicted_when_cut_off_while_thinking():
    cut = "<think>so the answer is B) CWE-79 T1059 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert scoring.predict_letter(cut, "ABCD") is None and scoring.predict_cwe(cut) is None
    assert scoring.predict_techniques(cut) == set() and scoring.predict_cvss(cut) is None


def test_cwe_and_techniques():
    assert scoring.predict_cwe(after("It maps to CWE-079.")) == "CWE-79"
    assert scoring.predict_techniques(after("T1001 explains x\nT1059.001, T1071")) == {"T1059", "T1071"}
    assert scoring.set_f1({"T1059", "T1071"}, {"T1059"}) == pytest.approx(2 / 3)
    assert scoring.set_f1(set(), {"T1059"}) == 0.0


# Published CVSS v3.1 base scores for well-known vector shapes.
@pytest.mark.parametrize("vector,expected", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", 5.5),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss(vector, expected):
    assert scoring.cvss_base_score("CVSS:3.1/" + vector) == expected


def test_cvss_rejects_incomplete_vectors():
    assert scoring.cvss_base_score("CVSS:3.1/AV:N/AC:L") is None


def test_task_scores():
    assert score({"task": "mcq", "gold": "b"}, after("B")) == 1.0
    assert score({"task": "rcm", "gold": "CWE-79"}, after("CWE-79")) == 1.0
    assert score({"task": "ate", "gold": "T1059, T1071"}, after("T1059, T1071")) == 1.0
    gold = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert score({"task": "vsp", "gold": gold}, after(gold)) == 0.0
    assert score({"task": "vsp", "gold": gold}, "<think>cut") == 10.0


def test_balanced_sample_is_fixed_and_even():
    categories = ["a"] * 50 + ["b"] * 50 + ["c"] * 3
    picked = balanced_sample(categories, 20, 42)
    assert picked == balanced_sample(categories, 20, 42) and len(set(picked)) == 20
    assert [sum(categories[i] == c for i in picked) for c in "abc"] == [9, 8, 3]


def test_paired_bootstrap():
    result = paired_bootstrap([1.0] * 30, [0.0] * 30)
    assert (result["delta"], result["ci_low"], result["ci_high"]) == (1.0, 1.0, 1.0)
    assert paired_bootstrap([1.0, 0.0] * 20, [1.0, 0.0] * 20)["ci_low"] == 0.0


def test_exemplars_load_as_three_chat_turn_pairs():
    from ctirl.eval import exemplars

    messages = exemplars.load()
    assert [m["role"] for m in messages] == ["user", "assistant"] * 3
    assert messages[1]["content"].splitlines()[-1] == "T1666, T1673"
    assert messages[3]["content"].splitlines()[-1] == "CWE-1022"
    assert messages[5]["content"].splitlines()[-1] == "B"
    assert "Limits" not in messages[5]["content"]
    assert "</think>" not in "".join(m["content"] for m in messages)
