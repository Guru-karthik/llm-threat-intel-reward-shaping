"""Time CyberSOCEval generation to cost it. Outputs are discarded and never scored."""

import json
import os
import random
import shutil
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if shutil.which("cc") is None:
    os.environ.setdefault("CC", str(ROOT / "scripts/zig-cc"))
os.environ.setdefault("VLLM_USE_FLASHINFER_SAMPLER", "0")

from huggingface_hub import snapshot_download  # noqa: E402

from ctirl.eval import soceval  # noqa: E402
from ctirl.utils.pins import MODEL_ID, MODEL_REVISION  # noqa: E402


def main() -> int:
    from vllm import LLM, SamplingParams

    path = snapshot_download(MODEL_ID, revision=MODEL_REVISION, local_files_only=True)
    llm = LLM(model=path, quantization="bitsandbytes", dtype="bfloat16", max_model_len=40960,
              gpu_memory_utilization=0.85, seed=42)
    tok = llm.get_tokenizer()
    subset, full = soceval.load_malware(), soceval.load_malware(full=True)
    chosen = {i["id"] for i in subset}
    rest = defaultdict(list)
    for item in full:
        if item["id"] not in chosen:
            rest[item["report"]].append(item)
    grouped = []
    for report in random.Random(0).sample(sorted(rest), len(rest)):
        grouped += rest[report]
        if len(grouped) >= 40:
            break
    probes = {
        "malware_scattered": random.Random(0).sample(subset, 40),  # little report reuse
        "malware_grouped": grouped,  # whole groups of questions on one report
        "threatintel": random.Random(0).sample(soceval.load_threat_intel(), 40),
    }
    results = {}
    for name, items in probes.items():
        items = sorted(items, key=lambda i: i["report"])
        prompts = [tok.apply_chat_template([{"role": "user", "content": i["prompt"]}], tokenize=False,
                                           add_generation_prompt=True, enable_thinking=True) for i in items]
        llm.reset_prefix_cache()
        began, tokens = time.time(), []
        for params in (SamplingParams(temperature=0.6, top_p=0.95, top_k=20, min_p=0.0, n=3, max_tokens=4096, seed=42),
                       SamplingParams(temperature=0.0, max_tokens=4096)):
            tokens += [len(s.token_ids) for o in llm.generate(prompts, params) for s in o.outputs]
        seconds = time.time() - began
        results[name] = {"questions": len(items), "reports": len({i["report"] for i in items}),
                         "seconds": round(seconds), "seconds_per_question": round(seconds / len(items), 2),
                         "mean_tokens": round(sum(tokens) / len(tokens)),
                         "at_cap": round(sum(t >= 4096 for t in tokens) / len(tokens), 3)}
        print("PROBE " + name + " " + json.dumps(results[name]), flush=True)
    out = ROOT / "outputs/eval/soceval_timing.json"
    out.write_text(json.dumps(results, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
