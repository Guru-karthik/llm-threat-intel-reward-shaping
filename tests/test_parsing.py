"""Tests for the training parser (docs/answer_schema.md)."""

import pytest

from ctirl.rewards.parsing import answer_block, primary_id


def done(answer: str) -> str:
    return f"<think>x</think><answer>{answer}</answer>"


@pytest.mark.parametrize("family,answer,expected", [
    ("attack", "T1059.001", "T1059.001"),
    ("attack", "T1059.001: Command and Scripting Interpreter", "T1059.001"),
    ("attack", " t1059.001 \n", "T1059.001"),
    ("attack", "T1059.", "T1059"),
    ("attack", "T1059, T1003", "T1059"),
    ("attack", "T1059.0011", None),  # must not degrade into a real ID
    ("attack", "T10590", None),
    ("attack", "TA0002", None),
    ("attack", "M1038", None),
    ("cwe", "CWE-79: Cross-site Scripting", "CWE-79"),
    ("cwe", "cwe-089", "CWE-089"),
    ("cwe", "79", None),
])
def test_primary_id(family, answer, expected):
    assert primary_id(done(answer), family) == expected


def test_ids_outside_one_answer_block_do_not_count():
    assert primary_id("<think>T1059</think> T1059", "attack") is None
    assert primary_id(done("T1059") + "<answer>T1003</answer>", "attack") is None
    assert primary_id("<think>T1059", "attack") is None


def test_answer_inside_unclosed_thinking_does_not_count():
    # D43: a cut-off completion has no prediction, even if it wrote an answer block while thinking.
    assert primary_id("<think>so <answer>T1059</answer>", "attack") is None
    assert answer_block("<think>so <answer>T1059</answer>") is None
    assert answer_block("<answer>T1059</answer>") is None  # no thinking block at all in thinking mode


def test_answer_block_in_the_thinking_does_not_add_a_second_block():
    text = "<think>draft <answer>T1003</answer></think><answer>T1059</answer>"
    assert primary_id(text, "attack") == "T1059"


def test_thinking_off_reads_whole_completion():
    assert primary_id("<answer>T1059</answer>", "attack", thinking=False) == "T1059"
