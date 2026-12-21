"""Standalone vLLM decode throughput (4-bit NF4 base + LoRA), for the evaluation time estimate.

Synthetic prompts, every output forced to the cap. Measures tokens/s only; says nothing about quality.
"""

import argparse
import json
import os
import random
import shutil
import time
from pathlib import Path

if shutil.which("cc") is None:
    os.environ.setdefault("CC", str(Path(__file__).resolve().parent / "zig-cc"))

os.environ.setdefault("VLLM_USE_FLASHINFER_SAMPLER", "0")  # building FlashInfer needs nvcc, which is absent

from huggingface_hub import snapshot_download  # noqa: E402
from vllm import LLM, SamplingParams  # noqa: E402
from vllm.lora.request import LoRARequest  # noqa: E402

from ctirl.utils.pins import MODEL_ID, MODEL_REVISION  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--adapter", type=Path, default=Path("outputs/smoke/checkpoints/checkpoint-50"))
    p.add_argument("--gpu-mem-util", type=float, default=0.85)
    args = p.parse_args()

    path = snapshot_download(MODEL_ID, revision=MODEL_REVISION, local_files_only=True)
    llm = LLM(model=path, quantization="bitsandbytes", dtype="bfloat16", enable_lora=True, max_lora_rank=32,
              max_model_len=5632, gpu_memory_utilization=args.gpu_mem_util, seed=42)
    tok = llm.get_tokenizer()
    lora = LoRARequest("probe", 1, str(args.adapter))
    rng = random.Random(42)

    def prompt() -> str:
        words = "host process registry outbound connection archive account mail document task".split()
        body = " ".join(rng.choice(words) for _ in range(rng.randint(400, 1300)))
        return tok.apply_chat_template([{"role": "user", "content": "Name the ATT&CK technique.\n" + body}],
                                       tokenize=False, add_generation_prompt=True, enable_thinking=True)

    def run(n: int, cap: int) -> dict:
        params = SamplingParams(temperature=0.6, top_p=0.95, top_k=20, max_tokens=cap, min_tokens=cap, ignore_eos=True)
        prompts = [prompt() for _ in range(n)]
        start = time.time()
        outputs = llm.generate(prompts, params, lora_request=lora)
        seconds = time.time() - start
        tokens = sum(len(o.outputs[0].token_ids) for o in outputs)
        return {"requests": n, "cap": cap, "seconds": round(seconds, 1), "output_tokens": tokens,
                "output_tok_per_s": round(tokens / seconds, 1)}

    run(8, 64)  # warmup and kernel compilation, not reported
    for n, cap in ((48, 1024), (256, 1024), (128, 4096)):
        print("PROBE " + json.dumps(run(n, cap)), flush=True)


if __name__ == "__main__":
    main()
