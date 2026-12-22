"""Answer parsing as approved in docs/answer_schema.md: strict for the training reward, tolerant for evaluation."""

import re

from ctirl.rewards.format import completion_text

ID_PATTERNS = {
    # The lookarounds stop T1059.0011 or T10590 from being read as a shorter, real ID.
    "attack": re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9]|\.\d)", re.IGNORECASE),
    "cwe": re.compile(r"(?<![A-Za-z0-9])CWE-\d+(?![A-Za-z0-9])", re.IGNORECASE),
}
_ANSWER = re.compile(r"<answer>(.*?)</answer>", re.DOTALL)


def after_thinking(completion: str | list[dict], thinking: bool = True) -> str | None:
    """The text a prediction may come from: what follows the last `</think>`.

    A completion with no `</think>` was cut off while thinking, or never closed its block, and has no
    prediction (D43, docs/answer_schema.md): an answer inside the thinking block does not count. With
    thinking off the template pre-fills the empty block into the prompt, so the whole completion counts.
    """
    text = completion_text(completion)
    if not thinking:
        return text
    _, closed, tail = text.rpartition("</think>")
    return tail if closed else None


def answer_block(completion: str | list[dict], thinking: bool = True) -> str | None:
    """Content of the one answer block after the thinking block, or None unless there is exactly one."""
    text = after_thinking(completion, thinking)
    if text is None:
        return None
    if text.count("<answer>") != 1 or text.count("</answer>") != 1:
        return None
    match = _ANSWER.search(text)
    return match.group(1).strip() if match else None


def primary_id(completion: str | list[dict], family: str, thinking: bool = True) -> str | None:
    """The first ID of the task's family in the answer block; later mentions earn nothing."""
    block = answer_block(completion, thinking)
    match = ID_PATTERNS[family].search(block) if block is not None else None
    return match.group(0).upper() if match else None


def eval_prediction(completion: str | list[dict], family: str) -> str | None:
    """Evaluation only: the answer block if there is exactly one, else the last ID after `</think>`.

    So that a system is not scored as wrong on the taxonomy merely for omitting tags; format compliance is
    reported separately. A completion cut off inside the think block has no prediction.
    """
    if answer_block(completion) is not None:
        return primary_id(completion, family)
    tail = after_thinking(completion)
    matches = ID_PATTERNS[family].findall(tail) if tail is not None else []
    return matches[-1].upper() if matches else None
