"""Paired-bootstrap intervals for run A minus run B on the saved outputs of two runs. Runs no model."""

import json
import statistics as st
import sys
from pathlib import Path

from ctirl.eval.stats import paired_bootstrap

ROOT = Path(__file__).resolve().parents[1]
TASKS = ["ate", "mcq", "rcm", "vsp", "mmlu"]


def per_prompt(run: str, task: str, mode: str, key: str) -> dict[str, float]:
    rows = [json.loads(x) for x in (ROOT / "outputs/eval" / run / f"{task}.jsonl").read_text().splitlines()]
    by: dict[str, list[float]] = {}
    for r in rows:
        if r["mode"] == mode:
            by.setdefault(r["id"], []).append(r[key])
    return {i: st.mean(v) for i, v in by.items()}


def main(a: str, b: str) -> None:
    print(f"| Task | Pass | View | Prompts | {b} | {a} | {a} minus {b} | 95% interval |")
    print("|---|---|---|---|---|---|---|---|")
    for task in TASKS:
        for mode in ("sampled", "greedy"):
            for key, name in (("score_4096", "4,096"), ("score_1024", "1,024")):
                x, y = per_prompt(a, task, mode, key), per_prompt(b, task, mode, key)
                ids = sorted(x)
                res = paired_bootstrap([x[i] for i in ids], [y[i] for i in ids])
                print(f"| {task} | {mode} | {name} | {res['n']} | {st.mean(y.values()):.3f} "
                      f"| {st.mean(x.values()):.3f} | {res['delta']:+.3f} "
                      f"| {res['ci_low']:+.3f} to {res['ci_high']:+.3f} |")


if __name__ == "__main__":
    main(*sys.argv[1:3])
