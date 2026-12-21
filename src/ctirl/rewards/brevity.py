"""Brevity and repetition penalty on the closed think block, as in the research plan."""

import re

from ctirl.rewards.format import completion_text

MAX_WORDS = 750
PER_EXTRA_WORD = 0.002
MAX_LENGTH_PENALTY = 1.0
MAX_REPETITION_RATIO = 0.25
REPETITION_PENALTY = 0.8

_THINK = re.compile(r"<think>(.*?)</think>", re.DOTALL)


def reward_brevity(completion: str | list[dict], max_words: int = MAX_WORDS) -> float:
    match = _THINK.search(completion_text(completion))
    if not match:
        return 0.0
    words = match.group(1).split()
    penalty = 0.0
    if len(words) > max_words:
        penalty -= min(MAX_LENGTH_PENALTY, (len(words) - max_words) * PER_EXTRA_WORD)
    if len(words) > 16:
        ngrams = [tuple(words[i : i + 4]) for i in range(len(words) - 3)]
        if 1.0 - len(set(ngrams)) / len(ngrams) > MAX_REPETITION_RATIO:
            penalty -= REPETITION_PENALTY
    return penalty
