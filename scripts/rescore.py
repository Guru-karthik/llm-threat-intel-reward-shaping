"""Re-score saved completions with the current scoring code and compare with the stored scores. Runs no model.

Reports, per run, task and pass, how many rows change and the mean score before and after. Nothing is overwritten.
The 1,024 view is rebuilt by re-tokenising the completion text, which can differ in the last token from the
original token ids, so run it first with the code that produced the scores and expect no change.
"""

import json
import statistics as st
import sys
from pathlib import Path

from transformers import AutoTokenizer

from ctirl.eval.score_task import score
from ctirl.eval.tasks import load
from ctirl.utils.pins import MODEL_ID, MODEL_REVISION

ROOT = Path(__file__).resolve().parents[1]
SHORT, VIEW = 1024, 4096


def main(runs: list[str]) -> None:
    tok = AutoTokenizer.from_pretrained(MODEL_ID, revision=MODEL_REVISION)
    items = {}
    print("| Run | Task | Pass | Rows | Changed at 1,024 | Changed at 4,096 | Mean 1,024 before / after "
          "| Mean 4,096 before / after |")
    print("|---|---|---|---|---|---|---|---|")
    for run in map(Path, runs):
        for path in sorted(run.glob("*.jsonl")):
            task = path.stem
            items.setdefault(task, {i["id"]: i for i in load(task)})
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            for mode in ("sampled", "greedy"):
                part = [r for r in rows if r["mode"] == mode]
                if not part:
                    continue
                new = []
                for r in part:
                    ids = tok.encode(r["completion"], add_special_tokens=False)
                    new.append((score(items[task][r["id"]], tok.decode(ids[:SHORT], skip_special_tokens=True)),
                                score(items[task][r["id"]], r["completion"] if len(ids) <= VIEW
                                      else tok.decode(ids[:VIEW], skip_special_tokens=True))))
                c1 = sum(abs(a[0] - r["score_1024"]) > 1e-9 for a, r in zip(new, part, strict=True))
                c2 = sum(abs(a[1] - r["score_4096"]) > 1e-9 for a, r in zip(new, part, strict=True))
                print(f"| {run.name} | {task} | {mode} | {len(part)} | {c1} | {c2} | "
                      f"{st.mean(r['score_1024'] for r in part):.4f} / {st.mean(a[0] for a in new):.4f} | "
                      f"{st.mean(r['score_4096'] for r in part):.4f} / {st.mean(a[1] for a in new):.4f} |")


if __name__ == "__main__":
    main(sys.argv[1:] or [str(ROOT / "outputs/eval/b1"), str(ROOT / "outputs/eval/b1_soceval")])
