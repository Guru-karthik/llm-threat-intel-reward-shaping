"""Per-task answer extraction and scoring, identical for every system (docs/answer_schema.md)."""

import math
import re

from ctirl.rewards.format import completion_text
from ctirl.rewards.graph import normalise_id
from ctirl.rewards.parsing import ID_PATTERNS, answer_block, eval_prediction

_CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0, "C": 1},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_VECTOR = re.compile(r"CVSS:3\.[01](?:/[A-Z]{1,3}:[A-Z])+")


def final_text(completion: str) -> str | None:
    """The answer block if there is exactly one, else what follows `</think>`. None if cut off while thinking."""
    block = answer_block(completion)
    if block is not None:
        return block
    _, closed, tail = completion_text(completion).rpartition("</think>")
    return tail.strip() if closed else None


def predict_letter(completion: str, letters: str) -> str | None:
    """The last standalone option letter on the last line that has one."""
    text = final_text(completion)
    if text is None:
        return None
    # "A" counts only when delimited, so the article in "A process was started" does not.
    pattern = re.compile(rf"(?<![A-Za-z0-9])([{letters}])(?=$|[).:*\]\"'}}])")
    for line in reversed(text.splitlines()):
        found = pattern.findall(line.strip())
        if found:
            return found[-1]
    return None


def predict_cwe(completion: str) -> str | None:
    found = eval_prediction(completion, "cwe")
    return None if found is None else normalise_id(found)


def predict_techniques(completion: str) -> set[str]:
    """Main technique IDs from the answer block, else from the last line that names any."""
    block, text = answer_block(completion), final_text(completion)
    if text is None:
        return set()
    lines = [block] if block is not None else reversed(text.splitlines())
    for line in lines:
        found = ID_PATTERNS["attack"].findall(line)
        if found:
            return {f.upper().split(".")[0] for f in found}
    return set()


def set_f1(predicted: set[str], gold: set[str]) -> float:
    hits = len(predicted & gold)
    return 2 * hits / (len(predicted) + len(gold)) if hits else 0.0


def cvss_base_score(vector: str) -> float | None:
    """CVSS v3.1 base score, or None if a base metric is missing or has an unknown value."""
    metrics = dict(part.split(":", 1) for part in vector.split("/")[1:] if ":" in part)
    try:
        w = {name: table[metrics[name]] for name, table in _CVSS_WEIGHTS.items()}
        changed = metrics["S"] == "C"
        privileges = _PR[metrics["S"]][metrics["PR"]]
    except KeyError:
        return None
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * w["AV"] * w["AC"] * privileges * w["UI"]
    raw = min((1.08 if changed else 1.0) * (impact + exploitability), 10.0)
    scaled = round(raw * 100000)  # the specification's round-up, free of floating point drift
    return scaled / 100000 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10


def predict_cvss(completion: str) -> float | None:
    text = final_text(completion)
    found = _VECTOR.findall(text) if text is not None else []
    return cvss_base_score(found[-1]) if found else None
