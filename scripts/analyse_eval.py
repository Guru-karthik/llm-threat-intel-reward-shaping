"""Parse, truncation and loop statistics for finished evaluation runs. Reads outputs/eval; runs no model."""

import json
import statistics as st
import sys
from pathlib import Path

from ctirl.eval import scoring, soceval
from ctirl.eval.tasks import load

ROOT = Path(__file__).resolve().parents[1]
CAP = 4096


def parsed(task: str, completion: str, letters: str | None) -> bool:
    if task == "ate":
        return bool(scoring.predict_techniques(completion))
    if task == "mcq":
        return scoring.predict_letter(completion, "ABCD") is not None
    if task == "mmlu":
        return scoring.predict_letter(completion, letters) is not None
    if task == "rcm":
        return scoring.predict_cwe(completion) is not None
    if task == "vsp":
        return scoring.predict_cvss(completion) is not None
    return soceval.predict_options(completion) is not None


def repetition(completion: str, window: int = 400) -> float:
    """Share of word 4-grams in the last `window` words that repeat an earlier one in that window."""
    words = completion.split()[-window:]
    grams = [tuple(words[i : i + 4]) for i in range(len(words) - 3)]
    return 1 - len(set(grams)) / len(grams) if grams else 0.0


def rows_of(run: Path, task: str) -> list[dict]:
    return [json.loads(line) for line in (run / f"{task}.jsonl").read_text().splitlines()]


def main(run_dirs: list[str]) -> None:
    print("| Run | Task | Pass | Completions | Score (unparsed counted wrong) | Parse rate | Hit 4,096 "
          "| Thinking closed | Diagnostic only: score among parsed |")
    print("|---|---|---|---|---|---|---|---|---|")
    loops = []
    for run in map(Path, run_dirs):
        for path in sorted(run.glob("*.jsonl")):
            task = path.stem
            letters = {i["id"]: i["letters"] for i in load("mmlu")} if task == "mmlu" else {}
            rows = rows_of(run, task)
            for mode in ("sampled", "greedy"):
                part = [r for r in rows if r["mode"] == mode]
                ok = [r for r in part if parsed(task, r["completion"], letters.get(r["id"]))]
                share = lambda n: f"{100 * n / len(part):.1f}%"  # noqa: E731
                closed = sum("</think>" in r["completion"] for r in part)
                capped = sum(r["tokens"] >= CAP for r in part)
                print(f"| {run.name} | {task} | {mode} | {len(part)} | {st.mean(r['score_4096'] for r in part):.3f} | "
                      f"{share(len(ok))} | {share(capped)} | {share(closed)} | "
                      f"{st.mean(r['score_4096'] for r in ok):.3f} |")
                loops += [(run.name, task, mode, "</think>" in r["completion"], repetition(r["completion"]))
                          for r in part]
    print("\nLoop heuristic (untuned): repetition in the last 400 words, the share of word 4-grams already seen "
          "in that window; loop-like = above 0.5")
    print("| Run | Task | Thinking | Completions | Median | 90th pct. | Loop-like |")
    print("|---|---|---|---|---|---|---|")
    keys = sorted({(a, b) for a, b, *_ in loops})
    for run, task in keys:
        for label, flag in (("closed", True), ("never closed", False)):
            values = sorted(r for a, b, _, c, r in loops if (a, b) == (run, task) and c == flag)
            if values:
                print(f"| {run} | {task} | {label} | {len(values)} | {st.median(values):.2f} | "
                      f"{values[int(0.9 * (len(values) - 1))]:.2f} | "
                      f"{100 * sum(v > 0.5 for v in values) / len(values):.0f}% |")


if __name__ == "__main__":
    main(sys.argv[1:] or [str(ROOT / "outputs/eval/b1"), str(ROOT / "outputs/eval/b1_soceval")])
