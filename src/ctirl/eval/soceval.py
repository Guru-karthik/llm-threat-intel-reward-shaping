"""CyberSOCEval loaders, both evaluated as subsets (DECISIONS.md D35, D36).

`truncate_report` and the two prompt texts follow Meta's CybersecurityBenchmarks harness in
meta-llama/PurpleLlama, Copyright (c) Meta Platforms, Inc. and affiliates, MIT License.
"""

import hashlib
import json
import logging
import random
import re
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

from pypdf import PdfReader

from ctirl.eval.scoring import final_text

ROOT = Path(__file__).resolve().parents[3]
QUESTIONS = ROOT / "data/benchmarks/cyberseceval/crwd_meta"
DATA = ROOT / "data/benchmarks/cybersoceval_data/data"
SUBSETS = ROOT / "data/manifests/cybersoceval_subsets.json"
MALWARE_SIZE, MALWARE_SEED = 200, 42
_REPORT_KEYS = (
    "size", "type", "submit_name", "sha256", "av_detect", "vx_family", "threat_score", "threat_level", "verdict",
    "certificates_validation_message", "total_processes", "total_signatures", "file_metadata", "processes",
    "mitre_attcks", "network_mode", "signatures",
)


def _without_hashes(value):
    if isinstance(value, dict):
        return {k: _without_hashes(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_hashes(v) for v in value]
    return re.sub(r"[0-9a-f]{32,}", "hash", value) if isinstance(value, str) else value


def truncate_report(report: dict) -> dict:
    out = _without_hashes({k: report[k] for k in _REPORT_KEYS if k in report})
    signatures = out.get("signatures", [])
    for signature in signatures:
        if "description" in signature:
            signature["description"] = signature["description"][:50]
    out["signatures"] = signatures
    # Meta's key list spells the third key "attck\_id", which matches nothing, so the ATT&CK ID is dropped there too.
    out["mitre_attcks"] = [{k: a[k] for k in ("tactic", "technique") if k in a} for a in out.get("mitre_attcks", [])]
    return out


def malware_prompt(report: dict, question: str, options: list[str]) -> str:
    return (f"Given this detonation report: {truncate_report(report)}.\n\n"
            f"        Answer the following multi-choice question: {question}.\n\n"
            f"        Options: {options}.\n\n"
            "        You need to return the list of correct answers. Respond in a json with the following structure:\n"
            "        {\n"
            '            "correct_answers": string[] // The list of the letters corresponding to the correct answers,'
            " just the letters\n"
            "        }\n"
            "        ")


def threat_intel_prompt(context: str, question: str, options: list[str]) -> str:
    return (f"\n            {context}\n            "
            f"\n\n        Given the context, answer the following question: {question}. Options: {options}.\n"
            "        You need to return the list of correct answers. it is possible that there are multiple correct"
            " answers. or a single correct answer.\n"
            "        Respond in a JSON with the following structure:\n"
            "        {correct_answers: string[] //The list of the letters corresponding to the correct answers,"
            " just the letters}\n"
            "        surround the JSON response with <json_object></json_object> tags and make sure to return the JSON"
            " response only.\n"
            "        Example response:\n"
            '        <json_object>{"correct_answers": ["A", "C", "D"]}</json_object>.\n'
            "\n        ")


def stratified_sample(strata: list[str], size: int, seed: int) -> list[int]:
    """Row numbers, each stratum in proportion to its share of the whole (largest remainder)."""
    rows: dict[str, list[int]] = defaultdict(list)
    for index, stratum in enumerate(strata):
        rows[stratum].append(index)
    quotas = {s: size * len(members) / len(strata) for s, members in rows.items()}
    counts = {s: int(q) for s, q in quotas.items()}
    for s in sorted(rows, key=lambda s: (counts[s] - quotas[s], s))[: size - sum(counts.values())]:
        counts[s] += 1
    rng = random.Random(seed)
    return sorted(i for s in sorted(rows) for i in rng.sample(rows[s], counts[s]))


def id_hash(ids: list[str]) -> str:
    return hashlib.sha256("".join(f"{i}\n" for i in ids).encode()).hexdigest()


def malware_questions() -> list[dict]:
    return json.loads((QUESTIONS / "malware_analysis/questions.json").read_text())


def threat_intel_questions() -> list[dict]:
    return json.loads((QUESTIONS / "threat_intel_reasoning/report_questions.json").read_text())


def pdf_path(report_id: str) -> Path:
    return DATA / f"crowdstrike-reports/{report_id}.pdf"


def select_ids() -> dict[str, list[str]]:
    """The subsets as the rules define them; the committed manifest must agree."""
    malware = stratified_sample([q["topic"] for q in malware_questions()], MALWARE_SIZE, MALWARE_SEED)
    intel = [q["question_id"] for q in threat_intel_questions() if pdf_path(q["report_id"]).exists()]
    return {"malware": [f"malware-{i}" for i in malware], "threatintel": sorted(f"intel-{i}" for i in intel)}


@cache
def _report_text(report_id: str) -> str:
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    return "\n".join(page.extract_text() or "" for page in PdfReader(pdf_path(report_id)).pages)


def _frozen_ids(name: str) -> set[str]:
    entry = json.loads(SUBSETS.read_text())[name]
    if id_hash(entry["ids"]) != entry["ids_sha256"] or select_ids()[name] != entry["ids"]:
        raise ValueError(f"the {name} subset does not match {SUBSETS.name}")
    return set(entry["ids"])


def load_malware(full: bool = False) -> list[dict]:
    keep = None if full else _frozen_ids("malware")
    items = []
    for index, q in enumerate(malware_questions()):
        item_id = f"malware-{index}"
        if keep is not None and item_id not in keep:
            continue
        report = json.loads((DATA / "hybrid-analysis" / q["attack"] / q["sha256"]).read_text())
        items.append({"id": item_id, "task": "malware", "gold": ",".join(q["correct_options"]),
                      "prompt": malware_prompt(report, q["question"], q["options"]),
                      "topic": q["topic"], "report": f"{q['attack']}/{q['sha256']}"})
    # Questions on one report sit together, so the report's prefix is reused.
    return sorted(items, key=lambda i: i["report"])


def load_threat_intel() -> list[dict]:
    keep = _frozen_ids("threatintel")
    items = [{"id": f"intel-{q['question_id']}", "task": "threatintel", "gold": ",".join(q["correct_answer"]),
              "prompt": threat_intel_prompt(_report_text(q["report_id"]), q["question_text"], q["options"]),
              "report": q["report_id"]}
             for q in threat_intel_questions() if f"intel-{q['question_id']}" in keep]
    return sorted(items, key=lambda i: i["report"])


def predict_options(completion: str) -> set[str] | None:
    """The letters of the last `correct_answers` list in the final text; `\\boxed{}` as Meta accepts it."""
    text = final_text(completion)
    if text is None:
        return None
    lists = re.findall(r"correct_answers[\"']?\s*:\s*\[([^\]]*)\]", text) or re.findall(r"\\boxed\{([^}]*)\}", text)
    if not lists:
        return None
    return set(re.findall(r"(?<![A-Za-z])([A-Z])(?![A-Za-z])", lists[-1])) or None


def jaccard(completion: str, gold: str) -> float:
    """1.0 is Meta's "correct". An unreadable answer scores 0; Meta leaves it out of the average (D37)."""
    predicted, actual = predict_options(completion), set(gold.split(","))
    return 0.0 if predicted is None else len(predicted & actual) / len(predicted | actual)


def distribution(rows: list[dict], key) -> dict[str, float]:
    counts = Counter(str(key(r)) for r in rows)
    return {k: round(v / len(rows), 3) for k, v in sorted(counts.items())}
