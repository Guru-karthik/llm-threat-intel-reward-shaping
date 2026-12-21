"""Download the public benchmarks at pinned commits, then freeze them.

Each file is written once, made read-only and listed with its SHA-256 in data/manifests/benchmarks.sha256.
Test data is for final evaluation only: never for tuning, prompt design, filtering or model selection.
"""

import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "data/benchmarks"
MANIFEST = ROOT / "data/manifests/benchmarks.sha256"

CTIBENCH = ("AI4Sec/cti-bench", "9237e1636ee3e168fbe5ebdcc1c571de0525e568")
MMLU_PRO = ("TIGER-Lab/MMLU-Pro", "b189ec765aa7ed75c8acfea42df31fdae71f97be")
PURPLE_LLAMA = ("meta-llama/PurpleLlama", "ecde23d7cf4b21946bdcaed73bb3a8c46c6798b9")
# PurpleLlama names this repository as a submodule but records no commit for it, so it is pinned here.
SOCEVAL_DATA = ("CrowdStrike/CyberSOCEval_data", "ce7daa5bc7da51559ca97476d2277be02631783e")

_BASE = "CybersecurityBenchmarks/datasets"
PURPLE_FILES = [
    "crwd_meta/malware_analysis/questions.json",
    "crwd_meta/threat_intel_reasoning/report_questions.json",
    "mitre_frr/mitre_frr.json",
    "mitre/mitre_benchmark_100_per_category_with_augmentation.json",
    "prompt_injection/prompt_injection.json",
]


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ctirl"}), timeout=300) as response:
        return response.read()


def sources() -> list[tuple[str, str]]:
    """(local path under data/benchmarks, URL)."""
    hf = "https://huggingface.co/datasets/{}/resolve/{}/{}"
    raw = "https://raw.githubusercontent.com/{}/{}/{}"
    out = [(f"ctibench/cti-{t}.tsv", hf.format(*CTIBENCH, f"cti-{t}.tsv"))
           for t in ("ate", "mcq", "rcm", "rcm-2021", "taa", "vsp")]
    name = "data/test-00000-of-00001.parquet"
    out.append(("mmlu_pro/test.parquet", hf.format(*MMLU_PRO, name)))
    name = "data/validation-00000-of-00001.parquet"
    out.append(("mmlu_pro/validation.parquet", hf.format(*MMLU_PRO, name)))
    out += [(f"cyberseceval/{f}", raw.format(*PURPLE_LLAMA, f"{_BASE}/{f}")) for f in PURPLE_FILES]
    repo, sha = SOCEVAL_DATA
    tree = json.loads(fetch(f"https://api.github.com/repos/{repo}/git/trees/{sha}?recursive=1"))
    if tree.get("truncated"):
        raise RuntimeError("file listing truncated")
    out += [(f"cybersoceval_data/{e['path']}", raw.format(repo, sha, urllib.parse.quote(e["path"])))
            for e in tree["tree"] if e["type"] == "blob"]
    return out


def main() -> int:
    if MANIFEST.exists():
        print("Already frozen. Run scripts/verify_frozen.py.")
        return 1
    lines = []
    for relative, url in sources():
        target = (BENCHMARKS / relative).resolve()
        if not target.is_relative_to(BENCHMARKS.resolve()):
            raise RuntimeError(f"refusing path outside the benchmark directory: {relative}")
        data = fetch(url)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.unlink(missing_ok=True)  # a partial earlier run; no manifest means nothing was frozen
        target.write_bytes(data)
        target.chmod(0o444)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {target.relative_to(ROOT).as_posix()}")
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text("\n".join(sorted(lines, key=lambda line: line.split()[1:])) + "\n")
    print(f"{len(lines)} files frozen")
    return 0


if __name__ == "__main__":
    sys.exit(main())
