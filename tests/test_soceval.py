import json

import pytest

from ctirl.eval import soceval


@pytest.mark.parametrize("completion, expected", [
    ('<think>x</think>\n{"correct_answers": ["A", "C"]}', {"A", "C"}),
    ('<think>x</think>\n<json_object>{"correct_answers": ["B"]}</json_object>', {"B"}),
    ('<think>x</think>\n{correct_answers: [A, D]}', {"A", "D"}),
    ('<think>x</think>\nThe answer is $\\boxed{B, C}$', {"B", "C"}),
    ('<think>maybe {"correct_answers": ["A"]}</think>\nNo idea', None),
    ('<think>{"correct_answers": ["A"]}', None),
])
def test_predict_options(completion, expected):
    assert soceval.predict_options(completion) == expected


def test_jaccard():
    done = '<think>x</think>{"correct_answers": ["A", "B"]}'
    assert soceval.jaccard(done, "A,B") == 1.0
    assert soceval.jaccard(done, "A,C") == pytest.approx(1 / 3)
    assert soceval.jaccard("<think>cut off", "A") == 0.0


def test_stratified_sample_is_proportional_and_reproducible():
    strata = ["a"] * 60 + ["b"] * 30 + ["c"] * 10
    picked = soceval.stratified_sample(strata, 20, 42)
    assert picked == soceval.stratified_sample(strata, 20, 42)
    assert [sum(strata[i] == s for i in picked) for s in "abc"] == [12, 6, 2]


def test_manifest_ids_match_their_hashes():
    manifest = json.loads(soceval.SUBSETS.read_text())
    assert [manifest[k]["count"] for k in ("malware", "threatintel")] == [200, 281]
    for entry in manifest.values():
        assert len(set(entry["ids"])) == entry["count"]
        assert soceval.id_hash(entry["ids"]) == entry["ids_sha256"]


def test_report_truncation():
    report = {"sha256": "a" * 64, "extra": 1, "signatures": [{"description": "z" * 80}],
              "mitre_attcks": [{"tactic": "t", "technique": "n", "attck_id": "T1059"}]}
    out = soceval.truncate_report(report)
    assert out == {"sha256": "hash", "signatures": [{"description": "z" * 50}],
                   "mitre_attcks": [{"tactic": "t", "technique": "n"}]}
    assert report["sha256"] == "a" * 64
