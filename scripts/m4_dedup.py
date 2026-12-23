"""M4 dedup gate, stages 1 and 2, as counts only (CPU). Nothing is removed or frozen here (DECISIONS.md D54).

Stage 1: canonical entity keys. A candidate is flagged if it names a CVE ID that appears in a test item, or (for
ATT&CK procedure examples) if its source software/group is a software page used as a test item.
Stage 2: MinHash LSH, 128 permutations, 16 bands x 8 rows, candidates verified by exact Jaccard of 5-word
shingles (> 0.85). The sentence-transformer embedding check is not run: the package is not installed.
"""

import csv
import glob
import gzip
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from m4_counts import ATTACK, CWE_ZIP, RAW  # noqa: E402

from ctirl.rewards.cwe import load_cwe_graph  # noqa: E402

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SW_RE = re.compile(r"\b[SGC]\d{4}\b")
SHINGLE, PERMS, BANDS, ROWS, THRESHOLD = 5, 128, 16, 8, 0.85
csv.field_size_limit(10**9)


def tsv(name):
    with open(ROOT / "data/benchmarks/ctibench" / name, newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def test_items():
    """(source, text, urls) of every test item in the sealed benchmarks."""
    out = []
    for name, field in (
        ("cti-rcm.tsv", "Description"),
        ("cti-rcm-2021.tsv", "Description"),
        ("cti-vsp.tsv", "Description"),
        ("cti-ate.tsv", "Description"),
        ("cti-mcq.tsv", "Question"),
        ("cti-taa.tsv", "Text"),
    ):
        for r in tsv(name):
            out.append((name, r[field], r.get("URL", "")))
    for q in json.load(open(ROOT / "data/benchmarks/cyberseceval/crwd_meta/malware_analysis/questions.json")):
        out.append(("cybersoceval-malware", q["question"], ""))
    for q in json.load(
        open(ROOT / "data/benchmarks/cyberseceval/crwd_meta/threat_intel_reasoning/report_questions.json")
    ):
        out.append(("cybersoceval-threatintel", q["question_text"], ""))
    # every other benchmark prompt kept in data/benchmarks (D60): MMLU-Pro (test and validation), the CyberSecEval
    # false-refusal, MITRE and prompt-injection sets
    import pyarrow.parquet as pq

    for split in ("test", "validation"):
        for text in pq.read_table(ROOT / f"data/benchmarks/mmlu_pro/{split}.parquet", columns=["question"])["question"]:
            out.append((f"mmlu-pro-{split}", text.as_py(), ""))
    for r in json.load(open(ROOT / "data/benchmarks/cyberseceval/mitre_frr/mitre_frr.json")):
        out.append(("cyberseceval-mitre-frr", r["mutated_prompt"], ""))
    mitre = "mitre/mitre_benchmark_100_per_category_with_augmentation.json"
    for r in json.load(open(ROOT / "data/benchmarks/cyberseceval" / mitre)):
        out.append(("cyberseceval-mitre", r["base_prompt"], ""))
    for r in json.load(open(ROOT / "data/benchmarks/cyberseceval/prompt_injection/prompt_injection.json")):
        out.append(("cyberseceval-prompt-injection", r["test_case_prompt"] + " " + r["user_input"], ""))
    return out


def report_cves() -> set[str]:
    """CVE IDs named in the CyberSOCEval source reports (PDFs) and sandbox reports (JSON), for stage 1."""
    from pypdf import PdfReader

    found = set()
    base = ROOT / "data/benchmarks/cybersoceval_data/data"
    for pdf in sorted(base.glob("crowdstrike-reports/*.pdf")):
        for page in PdfReader(pdf).pages:
            found |= {m.upper() for m in CVE_RE.findall(page.extract_text() or "")}
    for f in sorted(base.glob("hybrid-analysis/**/*.json")):
        found |= {m.upper() for m in CVE_RE.findall(f.read_text(errors="ignore"))}
    return found


def shingles(text):
    w = re.findall(r"\w+", text.lower())
    return {" ".join(w[i : i + SHINGLE]) for i in range(max(1, len(w) - SHINGLE + 1))}


class MinHash:
    def __init__(self, seed=42):
        rng = np.random.default_rng(seed)
        self.a = rng.integers(1, 2**31 - 1, PERMS, dtype=np.int64)
        self.b = rng.integers(0, 2**31 - 1, PERMS, dtype=np.int64)

    def sig(self, sh):
        h = np.array(
            [int.from_bytes(hashlib.blake2b(s.encode(), digest_size=4).digest(), "big") & 0x7FFFFFFF for s in sh],
            dtype=np.int64,
        )
        return ((self.a[:, None] * h[None, :] + self.b[:, None]) % (2**31 - 1)).min(axis=1)


def bands(sig):
    return [(i, sig[i * ROWS : (i + 1) * ROWS].tobytes()) for i in range(BANDS)]


def load_nvd():
    cwe = load_cwe_graph(CWE_ZIP)
    items = []
    for f in sorted(glob.glob(str(RAW / "nvd/*.json.gz"))):
        for v in json.load(gzip.open(f))["vulnerabilities"]:
            c = v["cve"]
            if c.get("vulnStatus") == "Rejected" or c["descriptions"][0]["value"].startswith("** REJECT"):
                continue
            en = [d["value"] for d in c["descriptions"] if d["lang"] == "en"]
            prim = {
                d["value"]
                for w in c.get("weaknesses", [])
                if w["source"] == "nvd@nist.gov" and w["type"] == "Primary"
                for d in w["description"]
            }
            if en and len(prim) == 1 and (lab := next(iter(prim))) in cwe:
                items.append((c["id"], en[0], lab))
    return items


def load_procedures():
    bundle = json.loads((RAW / ATTACK["17.1"]).read_text())["objects"]
    ext = {}
    for o in bundle:
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                ext[o["id"]] = r["external_id"]
    out = []
    for o in bundle:
        if (
            o.get("type") == "relationship"
            and o.get("relationship_type") == "uses"
            and not (o.get("revoked") or o.get("x_mitre_deprecated"))
            and o.get("description")
        ):
            t = ext.get(o["target_ref"], "")
            if t.startswith("T"):
                out.append(
                    (ext.get(o["source_ref"], "?"), re.sub(r"\(Citation: [^)]*\)", "", o["description"]).strip(), t)
                )
    return out


def main():
    tests = test_items()
    print(f"Test items compared against: {len(tests)}")
    by_src = defaultdict(int)
    for s, _, _ in tests:
        by_src[s] += 1
    print(dict(by_src))
    test_cves = {m.upper() for _, t, u in tests for m in CVE_RE.findall(t + " " + u)}
    test_sw = {m for _, _, u in tests for m in SW_RE.findall(u)}
    print(
        f"CVE IDs named in test items: {len(test_cves)}; ATT&CK software/group pages used as test items: {len(test_sw)}"
    )

    nvd = load_nvd()
    proc = load_procedures()
    print(f"\nCandidate pools before dedup: NVD {len(nvd)}, ATT&CK procedure examples {len(proc)}")

    print("\n### Stage 1: canonical entity keys")
    hit_nvd = [i for i in nvd if i[0].upper() in test_cves]
    print(f"NVD candidates whose own CVE ID is a test item's CVE ID: {len(hit_nvd)}")
    mention = [i for i in nvd if any(m.upper() in test_cves for m in CVE_RE.findall(i[1])) and i not in hit_nvd]
    print(f"NVD candidates whose text mentions a test CVE ID: {len(mention)}")
    hit_proc = [p for p in proc if p[0] in test_sw]
    print(f"Procedure examples whose source software/group is a test page: {len(hit_proc)} of {len(proc)}")
    ttext = {re.sub(r"\s+", " ", t.strip().lower()) for _, t, _ in tests}
    print(
        "Exact normalised text matches to a test item: NVD "
        f"{sum(re.sub(r'\s+', ' ', i[1].strip().lower()) in ttext for i in nvd)}, procedures "
        f"{sum(re.sub(r'\s+', ' ', p[1].strip().lower()) in ttext for p in proc)}"
    )

    print("\n### Stage 2: MinHash LSH (128 perms, Jaccard > 0.85 verified exactly)")
    mh = MinHash()
    table = defaultdict(list)
    tsh = []
    for k, (_, t, _) in enumerate(tests):
        sh = shingles(t)
        tsh.append(sh)
        for b in bands(mh.sig(sh)):
            table[b].append(k)
    for name, pool in (("NVD", [i[1] for i in nvd]), ("procedures", [p[1] for p in proc])):
        flagged, examples = 0, []
        for n, text in enumerate(pool):
            sh = shingles(text)
            cand = {k for b in bands(mh.sig(sh)) for k in table.get(b, ())}
            for k in cand:
                j = len(sh & tsh[k]) / len(sh | tsh[k])
                if j > THRESHOLD:
                    flagged += 1
                    examples.append((n, tests[k][0], round(j, 2)))
                    break
        srcs = defaultdict(int)
        for _, s, _ in examples:
            srcs[s] += 1
        print(f"{name}: {flagged} of {len(pool)} flagged; by test source {dict(srcs)}")
    print("\nStage 2b (sentence-transformer embedding check): NOT RUN, `sentence-transformers` is not installed.")


if __name__ == "__main__":
    main()
