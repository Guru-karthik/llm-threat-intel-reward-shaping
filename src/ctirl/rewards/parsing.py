"""PROPOSED answer parser for docs/answer_schema.md. Not wired into any reward until approved."""

import re

from ctirl.rewards.format import completion_text

ID_PATTERNS = {
    # The lookarounds stop T1059.0011 or T10590 from being read as a shorter, real ID.
    "attack": re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9]|\.\d)", re.IGNORECASE),
    "cwe": re.compile(r"(?<![A-Za-z0-9])CWE-\d+(?![A-Za-z0-9])", re.IGNORECASE),
}
_ANSWER = re.compile(r"<answer>(.*?)</answer>", re.DOTALL)


def answer_block(completion: str | list[dict]) -> str | None:
    """Content of the answer block, or None unless there is exactly one."""
    text = completion_text(completion)
    if text.count("<answer>") != 1 or text.count("</answer>") != 1:
        return None
    match = _ANSWER.search(text)
    return match.group(1).strip() if match else None


def primary_id(completion: str | list[dict], family: str) -> str | None:
    """The first ID of the task's family in the answer block; later mentions earn nothing."""
    block = answer_block(completion)
    match = ID_PATTERNS[family].search(block) if block is not None else None
    return match.group(0).upper() if match else None
