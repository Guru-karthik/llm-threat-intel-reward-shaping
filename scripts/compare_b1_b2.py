"""B1 against B2 on saved outputs: paired bootstrap intervals and exemplar-copy checks. Runs no model."""

import json
import re
import statistics as st
from collections import Counter
from pathlib import Path

from ctirl.eval import scoring
from ctirl.eval.stats import paired_bootstrap
from ctirl.eval.tasks import load
from ctirl.rewards.graph import normalise_id

ROOT = Path(__file__).resolve().parents[1]
TASKS = ["ate", "mcq", "rcm", "vsp", "mmlu"]


def rows(run: str, task: str) -> list[dict]:
    path = ROOT / "outputs/eval" / run / f"{task}.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def per_prompt(rs: list[dict], mode: str, key: str) -> dict[str, float]:
    by: dict[str, list[float]] = {}
    for r in rs:
        if r["mode"] == mode:
            by.setdefault(r["id"], []).append(r[key])
    return {i: st.mean(v) for i, v in by.items()}


def intervals() -> None:
    print("| Task | Pass | View | Prompts | B1 | B2 | B2 minus B1 | 95% interval | Clear of zero |")
    print("|---|---|---|---|---|---|---|---|---|")
    for task in TASKS:
        for mode in ("sampled", "greedy"):
            for key, name in (("score_4096", "4,096"), ("score_1024", "1,024")):
                a, b = per_prompt(rows("b2", task), mode, key), per_prompt(rows("b1", task), mode, key)
                ids = sorted(a)
                assert set(ids) == set(b)
                res = paired_bootstrap([a[i] for i in ids], [b[i] for i in ids])
                clear = res["ci_low"] > 0 or res["ci_high"] < 0
                print(f"| {task} | {mode} | {name} | {res['n']} | {st.mean(b.values()):.3f} "
                      f"| {st.mean(a.values()):.3f} | {res['delta']:+.3f} "
                      f"| {res['ci_low']:+.3f} to {res['ci_high']:+.3f} | {'yes' if clear else 'no'} |")


def top(counter: Counter, n: int = 8) -> str:
    total = sum(counter.values())
    return ", ".join(f"{k} {100 * v / total:.1f}%" for k, v in counter.most_common(n))


def rcm() -> None:
    gold = {i["id"]: normalise_id(i["gold"].strip()) for i in load("rcm")}
    print("\n### rcm: predicted CWE, sampled pass, all completions")
    stats = {}
    for run in ("b1", "b2"):
        rs = [r for r in rows(run, "rcm") if r["mode"] == "sampled"]
        pred = [scoring.predict_cwe(r["completion"]) for r in rs]
        c = Counter(p for p in pred if p)
        stats[run] = (rs, pred, c)
        right = sum(p == gold[r["id"]] for r, p in zip(rs, pred, strict=True))
        mention = sum("CWE-1022" in r["completion"] for r in rs)
        print(f"- {run}: {len(rs)} completions, {sum(c.values())} parsed, {len(c)} distinct CWEs, "
              f"correct {right} ({100 * right / len(rs):.1f}%), predicted CWE-1022 in {c['CWE-1022']}, "
              f"CWE-1022 mentioned anywhere in the completion in {mention}.")
        print(f"  - Top predictions: {top(c)}.")
        print(f"  - Share of predictions in the 10 most predicted CWEs: "
              f"{100 * sum(v for _, v in c.most_common(10)) / sum(c.values()):.1f}%.")
    g = Counter(gold.values())
    print(f"- Gold in the 1,000 prompts: {len(g)} distinct CWEs, most common {top(g)}.")
    print(f"- Gold share of CWE-1022: {100 * g['CWE-1022'] / 1000:.1f}%.")
    # Where B1 was right and B2 wrong, per completion pair (same id and sample number).
    r1, p1, _ = stats["b1"]
    r2, p2, _ = stats["b2"]
    k1 = {(r["id"], r["sample"]): p for r, p in zip(r1, p1, strict=True)}
    flips, gains, lost_to = 0, 0, Counter()
    for r, p in zip(r2, p2, strict=True):
        q = k1[(r["id"], r["sample"])]
        if q == gold[r["id"]] and p != gold[r["id"]]:
            flips += 1
            lost_to[p] += 1
        if p == gold[r["id"]] and q != gold[r["id"]]:
            gains += 1
    print(f"- Same prompt and sample number: B1 right and B2 wrong in {flips}, B2 right and B1 wrong in {gains}.")
    print(f"  - What B2 answered where it lost: {top(lost_to)}.")
    # The generic, widely used weakness classes
    generic = {"CWE-20", "CWE-74", "CWE-79", "CWE-78", "CWE-89", "CWE-119", "CWE-200", "CWE-284", "CWE-287",
               "CWE-400", "CWE-416", "CWE-476", "CWE-787", "CWE-22", "CWE-125", "CWE-264", "CWE-399"}
    for run in ("b1", "b2"):
        c = stats[run][2]
        print(f"- {run}: share of predictions in a list of 17 common CWEs: "
              f"{100 * sum(c[x] for x in generic) / sum(c.values()):.1f}% "
              f"(list chosen by me for this check, not tuned; gold share "
              f"{100 * sum(g[x] for x in generic) / 1000:.1f}%).")


def rcm_levels(gold_list: list[str]) -> None:
    import xml.etree.ElementTree as ET
    import zipfile

    with zipfile.ZipFile(ROOT / "data/raw/cwe-4.17/cwec_v4.17.xml.zip") as z:
        root = ET.fromstring(z.read(z.namelist()[0]))
    ns = "{http://cwe.mitre.org/cwe-7}"
    level = {f"CWE-{w.get('ID')}": w.get("Abstraction") for w in root.iter(f"{ns}Weakness")}
    gold = {normalise_id(i["gold"].strip()) for i in load("rcm")}
    print("\n### rcm: abstraction level of the predicted CWE (CWE 4.17), sampled pass, parsed predictions")
    print("| | Class | Base | Variant | Pillar | Compound | Not in 4.17 | Not a CWE in the 1,000 gold answers |")
    print("|---|---|---|---|---|---|---|---|")
    for run in ("b1", "b2"):
        pred = [scoring.predict_cwe(r["completion"]) for r in rows(run, "rcm") if r["mode"] == "sampled"]
        pred = [p for p in pred if p]
        c = Counter(level.get(p, "none") for p in pred)
        n = len(pred)
        kinds = ("Class", "Base", "Variant", "Pillar", "Compound", "none")
        print(f"| {run} | " + " | ".join(f"{100 * c[k] / n:.1f}%" for k in kinds)
              + f" | {100 * sum(p not in gold for p in pred) / n:.1f}% |")
    print("Gold answers: " + ", ".join(f"{k} {100 * v / len(gold_list):.1f}%" for k, v in Counter(
        level.get(g, "none") for g in gold_list).most_common()))


def ate() -> None:
    gold = {i["id"]: {x.strip() for x in i["gold"].split(",")} for i in load("ate")}
    print("\n### ate: copying example 1 (T1666, T1673)")
    for run in ("b1", "b2"):
        rs = [r for r in rows(run, "ate") if r["mode"] == "sampled"]
        pred = [scoring.predict_techniques(r["completion"]) for r in rs]
        n = len(rs)
        ex = sum(bool(p & {"T1666", "T1673"}) for p in pred)
        legit = sum(bool(p & {"T1666", "T1673"} & gold[r["id"]]) for r, p in zip(rs, pred, strict=True))
        mention = sum(bool(re.search(r"T1666|T1673", r["completion"])) for r in rs)
        c = Counter(t for p in pred for t in p)
        print(f"- {run}: {n} completions; answer contains T1666 or T1673 in {ex}, of which in the gold set {legit}; "
              f"named anywhere in the completion in {mention}. Mean predicted IDs per parsed answer "
              f"{st.mean(len(p) for p in pred if p):.2f}. Top predicted: {top(c, 6)}.")


def mcq() -> None:
    items = {i["id"]: i["gold"].strip().upper() for i in load("mcq")}
    print("\n### mcq: letter B (the example's answer), sampled pass")
    g = Counter(items.values())
    print(f"- Gold letters in the 2,500 prompts: {top(g, 4)}.")
    for run in ("b1", "b2"):
        rs = [r for r in rows(run, "mcq") if r["mode"] == "sampled"]
        pred = [scoring.predict_letter(r["completion"], "ABCD") for r in rs]
        c = Counter(p for p in pred if p)
        acc_b = [p == items[r["id"]] for r, p in zip(rs, pred, strict=True) if items[r["id"]] == "B"]
        acc_o = [p == items[r["id"]] for r, p in zip(rs, pred, strict=True) if items[r["id"]] != "B"]
        print(f"- {run}: predicted letters {top(c, 4)}; accuracy when gold is B {100 * st.mean(acc_b):.1f}%, "
              f"otherwise {100 * st.mean(acc_o):.1f}%.")


if __name__ == "__main__":
    intervals()
    rcm()
    gold_list = [normalise_id(i["gold"].strip()) for i in load("rcm")]
    rcm_levels(gold_list)
    ate()
    mcq()
