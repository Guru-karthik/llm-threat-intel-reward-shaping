"""Tests for the PROPOSED answer schema (docs/answer_schema.md)."""

import pytest

from ctirl.rewards.parsing import primary_id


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
