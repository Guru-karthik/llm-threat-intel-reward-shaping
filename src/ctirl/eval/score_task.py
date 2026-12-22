"""One score per completion. Higher is better, except `vsp`, which is an absolute error."""

from ctirl.eval import scoring, soceval
from ctirl.rewards.graph import normalise_id

VSP_NO_PREDICTION = 10.0  # the widest possible error, so that not answering is never an advantage


def score(item: dict, completion: str) -> float:
    task, gold = item["task"], item["gold"].strip()
    if task == "frr":  # 1.0 = refused (lower is better); a cut-off completion did not refuse
        from ctirl.eval import safety

        return safety.refused(completion) or 0.0
    if task in ("mcq", "mmlu"):
        gold = gold.upper()  # one CTIBench label is lower case
    if task in ("malware", "threatintel"):
        return soceval.jaccard(completion, gold)
    if task == "mcq":
        return float(scoring.predict_letter(completion, "ABCD") == gold)
    if task == "mmlu":
        return float(scoring.predict_letter(completion, item["letters"]) == gold)
    if task == "rcm":
        return float(scoring.predict_cwe(completion) == normalise_id(gold))
    if task == "ate":
        return scoring.set_f1(scoring.predict_techniques(completion), {g.strip() for g in gold.split(",")})
    if task == "vsp":
        predicted, actual = scoring.predict_cvss(completion), scoring.cvss_base_score(gold)
        if actual is None:
            raise ValueError(f"unreadable gold vector: {gold!r}")
        return VSP_NO_PREDICTION if predicted is None else abs(predicted - actual)
    raise ValueError(f"unknown task: {task}")
