"""Benchmark loaders. CTIBench prompts are sent verbatim, to every system alike."""

import csv
import random
from collections import defaultdict
from pathlib import Path

import pyarrow.parquet as pq

from ctirl.eval import soceval

BENCHMARKS = Path(__file__).resolve().parents[3] / "data/benchmarks"
CTIBENCH_TASKS = ("ate", "mcq", "rcm", "vsp")
MMLU_SIZE = 200
MMLU_SEED = 42
csv.field_size_limit(10**9)


def load_ctibench(task: str) -> list[dict]:
    with (BENCHMARKS / f"ctibench/cti-{task}.tsv").open(encoding="utf-8", newline="") as handle:
        rows = csv.DictReader(handle, delimiter="\t")
        return [{"id": f"{task}-{i}", "task": task, "prompt": r["Prompt"], "gold": r["GT"]} for i, r in enumerate(rows)]


def balanced_sample(categories: list[str], size: int, seed: int) -> list[int]:
    """Row numbers, spread as evenly as possible over the categories."""
    rows: dict[str, list[int]] = defaultdict(list)
    for index, category in enumerate(categories):
        rows[category].append(index)
    rng = random.Random(seed)
    for members in rows.values():
        rng.shuffle(members)
    picked: list[int] = []
    while len(picked) < min(size, len(categories)):
        for category in sorted(rows):
            if rows[category] and len(picked) < size:
                picked.append(rows[category].pop())
    return sorted(picked)


def load_mmlu() -> list[dict]:
    table = pq.read_table(BENCHMARKS / "mmlu_pro/test.parquet").to_pylist()
    items = []
    for index in balanced_sample([r["category"] for r in table], MMLU_SIZE, MMLU_SEED):
        row = table[index]
        options = "\n".join(f"{chr(65 + i)}) {o}" for i, o in enumerate(row["options"]))
        prompt = (f"{row['question']}\n\n{options}\n\n"
                  "The last line of your answer should contain only the letter of the correct option.")
        letters = "".join(chr(65 + i) for i in range(len(row["options"])))
        items.append({"id": f"mmlu-{row['question_id']}", "task": "mmlu", "prompt": prompt, "gold": row["answer"],
                      "letters": letters})
    return items


def load(task: str) -> list[dict]:
    if task == "malware":
        return soceval.load_malware()
    if task == "threatintel":
        return soceval.load_threat_intel()
    if task == "frr":
        from ctirl.eval import safety  # imported here: safety imports BENCHMARKS from this module

        return safety.load_frr()
    return load_mmlu() if task == "mmlu" else load_ctibench(task)
