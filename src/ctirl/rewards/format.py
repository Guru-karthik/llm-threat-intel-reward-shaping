"""Format reward over the completion exactly as TRL passes it to reward functions.

With thinking on (the project setting) the prompt ends at `<|im_start|>assistant\\n` and the model writes
`<think>` itself. With thinking off the template pre-fills an empty think block into the prompt, so the
completion holds the answer only. TRL strips `<|im_end|>` before the reward sees the text.
"""

import re

VALID = 0.5
EMPTY = -0.2
MALFORMED = -0.5

_TAGS_THINKING = ("<think>", "</think>", "<answer>", "</answer>")
_THINKING = re.compile(r"<think>(.*?)</think>\s*<answer>(.*?)</answer>", re.DOTALL)
_NO_THINKING = re.compile(r"<answer>(.*?)</answer>", re.DOTALL)


def completion_text(completion: str | list[dict]) -> str:
    """TRL gives a str for templated prompts and [{"role": "assistant", "content": ...}] for chat prompts."""
    if isinstance(completion, str):
        return completion
    message = completion[-1]
    if message.get("reasoning_content"):
        raise TypeError("completion was split into reasoning_content and content; the think block would be lost")
    return message["content"]


def reward_format(completion: str | list[dict], thinking: bool = True) -> float:
    text = completion_text(completion).strip()
    # One of each tag, so that a lazy match cannot swallow stray text or a second answer.
    once = _TAGS_THINKING if thinking else _TAGS_THINKING[2:]
    if any(text.count(tag) != 1 for tag in once):
        return MALFORMED
    if not thinking and ("<think>" in text or "</think>" in text):
        return MALFORMED
    match = (_THINKING if thinking else _NO_THINKING).fullmatch(text)
    if not match:
        return MALFORMED
    return VALID if all(group.strip() for group in match.groups()) else EMPTY
