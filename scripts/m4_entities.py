"""M4 entity coverage with the frozen extended list (D58): share of prompts with no extractable entity.

Two 100-prompt slices per source (seeds 42 and 43) of eligible prompts: NVD descriptions that are not dedup-flagged
or after the temporal cutoff, and procedure texts of at least 10 words not tied to a test software page. Prompt
texts only; no model output is involved.
"""

# ruff: noqa: E501
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from m4_dedup import SW_RE, load_nvd, test_items  # noqa: E402
from m4_pools import MIN_WORDS, procedures  # noqa: E402

from ctirl.eval import entities  # noqa: E402

PLAN_TYPES = ("ipv4", "hash", "registry_key", "event_id")


def report(name, texts, ex, seed):
    sample = random.Random(seed).sample(texts, 100)
    found = [ex.extract(t) for t in sample]
    plan = [{k: v for k, v in f.items() if k in PLAN_TYPES} for f in found]
    c = Counter(k for f in found for k in f)
    print(
        f"{name}, seed {seed}: no entity under the plan list {sum(not p for p in plan)}%, "
        f"under the extended list {sum(not f for f in found)}%; prompts with a type: "
        + ", ".join(f"{k} {v}" for k, v in c.most_common())
    )


def main():
    ex = entities.load_frozen()
    print("entity list sha256", ex.sha256(), "| software names", len(ex.names))
    nvd = [t for _, t, _ in load_nvd()]
    test_sw = {m for _, _, u in test_items() for m in SW_RE.findall(u)}
    proc = [p["text"] for p in procedures() if len(p["text"].split()) >= MIN_WORDS and p["source"] not in test_sw]
    print(f"eligible texts: NVD {len(nvd)} (before dedup flags), procedures {len(proc)}")
    for seed in (42, 43):
        report("NVD descriptions", nvd, ex, seed)
        report("Procedure examples (10+ words)", proc, ex, seed)
    # the same slice for every procedure text under 10 words, for reference only
    short = [p["text"] for p in procedures() if len(p["text"].split()) < MIN_WORDS]
    print(
        f"(reference) {len(short)} excluded short texts: no entity {sum(not ex.extract(t) for t in short) / len(short):.0%}"
    )


if __name__ == "__main__":
    main()
