"""Latency of one system on this machine. Prompts are used only for timing; outputs are discarded, never scored.

Measures, with vLLM and the same loading as the evaluation: (1) prefill time (one generated token) on a CTIBench
`mcq` prompt, at one request at a time; (2) decode speed at 1, 8 and 32 requests at once, with a fixed number of
generated tokens (EOS ignored so every request generates the same length); (3) from these, the end-to-end time
for a completion of the mean length B1 produces on `mcq` (879 tokens). One RTX-class GPU, 4-bit weights (8-bit
fp8 for the Foundation-Sec reference). Run it with no other job on the GPU.
"""

import argparse
import json
import os
import shutil
import statistics as st
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if shutil.which("cc") is None:
    os.environ.setdefault("CC", str(ROOT / "scripts/zig-cc"))
os.environ.setdefault("VLLM_USE_FLASHINFER_SAMPLER", "0")

from huggingface_hub import snapshot_download  # noqa: E402

from ctirl.eval.tasks import load  # noqa: E402
from ctirl.utils.pins import FSEC_ID, FSEC_REVISION, MODEL_ID, MODEL_REVISION  # noqa: E402

DECODE_TOKENS, MEAN_LEN = 512, 879


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--system", choices=["b1", "fsec"], required=True)
    p.add_argument("--fsec-quant", choices=["fp8", "bnb4"], default="fp8")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    from vllm import LLM, SamplingParams

    fsec = args.system == "fsec"
    model_id, revision = (FSEC_ID, FSEC_REVISION) if fsec else (MODEL_ID, MODEL_REVISION)
    quant = {"fp8": "fp8", "bnb4": "bitsandbytes"}[args.fsec_quant] if fsec else "bitsandbytes"
    llm = LLM(model=snapshot_download(model_id, revision=revision, local_files_only=True), quantization=quant,
              dtype="bfloat16", max_model_len=8192, gpu_memory_utilization=0.85, seed=42)
    tok = llm.get_tokenizer()
    items = load("mcq")[:64]
    prompts = [tok.apply_chat_template([{"role": "user", "content": i["prompt"]}], tokenize=False,
                                       add_generation_prompt=True, enable_thinking=True) for i in items]
    sample = dict(temperature=0.6, top_p=0.95, top_k=20, min_p=0.0, ignore_eos=True, seed=42)
    llm.generate(prompts[:4], SamplingParams(max_tokens=32, **sample))  # warm-up
    llm.reset_prefix_cache()

    prefill = []
    for prompt in prompts[:16]:
        llm.reset_prefix_cache()
        began = time.time()
        llm.generate([prompt], SamplingParams(max_tokens=1, **sample))
        prefill.append(time.time() - began)
    result = {"system": args.system, "model": f"{model_id}@{revision}",
              "precision": ("8-bit fp8" if args.fsec_quant == "fp8" else "4-bit bnb") if fsec else "4-bit bnb",
              "prompt_tokens_mean": round(st.mean(len(tok.encode(p)) for p in prompts[:16])),
              "prefill_s_median": round(st.median(prefill), 3), "decode": {}}
    for concurrent in (1, 8, 32):
        batch = prompts[:concurrent]
        llm.reset_prefix_cache()
        began = time.time()
        outputs = llm.generate(batch, SamplingParams(max_tokens=DECODE_TOKENS, **sample))
        seconds = time.time() - began
        generated = sum(len(s.token_ids) for o in outputs for s in o.outputs)
        rate = generated / seconds / concurrent
        result["decode"][str(concurrent)] = {
            "seconds": round(seconds, 2), "tokens": generated, "aggregate_tok_per_s": round(generated / seconds, 1),
            "per_request_tok_per_s": round(generated / seconds / concurrent, 1),
            "seconds_for_mean_length_completion": round(MEAN_LEN / rate + st.median(prefill), 1)}
        print(concurrent, result["decode"][str(concurrent)], flush=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
