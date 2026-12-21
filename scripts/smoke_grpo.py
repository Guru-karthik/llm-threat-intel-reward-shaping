# ruff: noqa: I001  (unsloth has to be imported before trl and transformers)
"""M1 smoke test and profiler: Dr. GRPO on the pinned Qwen3-4B with a toy reward.

Unsloth 4-bit NF4 + LoRA, rollouts from a vLLM engine in the same process
(--backend vllm) or from Hugging Face generate (--backend hf). Writes per-step
metrics, rollout throughput and peak VRAM to <out>/metrics.jsonl and
<out>/summary.json. Nothing trained here is a research model.
"""

import argparse
import json
import os
import random
import shutil
import sys
import threading
import time
from pathlib import Path

os.environ.setdefault("TORCH_CUDA_ARCH_LIST", "12.0")
os.environ.setdefault("PYTORCH_CUDA_ALLOC_CONF", "expandable_segments:True")
if shutil.which("cc") is None:  # Triton compiles launcher stubs while vLLM starts
    os.environ.setdefault("CC", str(Path(__file__).resolve().parent / "zig-cc"))

from unsloth import FastLanguageModel  # noqa: E402  (must precede trl/transformers)

import pynvml  # noqa: E402
import torch  # noqa: E402
from datasets import Dataset  # noqa: E402
from huggingface_hub import snapshot_download  # noqa: E402
from transformers import TrainerCallback  # noqa: E402
from trl import GRPOConfig, GRPOTrainer  # noqa: E402

from ctirl.rewards.composite import reward_functions  # noqa: E402
from ctirl.rewards.graph import load_attack_graph  # noqa: E402
from ctirl.utils.pins import MODEL_ID, MODEL_REVISION  # noqa: E402

ATTACK_BUNDLE = Path("data/raw/attack-17.1/enterprise-attack-17.1.json")
TARGET_MODULES = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
INSTRUCTION = (
    "Read the incident notes and name the single ATT&CK technique that fits best. "
    "Reason briefly, then give the ID inside <answer></answer>.\n\nIncident notes:\n"
)
EVENTS = [
    "A scheduled task named updater ran powershell.exe with an encoded command.",
    "The host opened an outbound connection on port 443 to an unfamiliar address.",
    "A registry run key was written under the current user hive.",
    "An archive was created in a temporary folder shortly before a large upload.",
    "A service account logged on interactively outside its usual hours.",
    "The mail gateway delivered a macro-enabled document to the finance team.",
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--steps", type=int, default=50)
    p.add_argument("--backend", choices=["vllm", "hf"], default="vllm")
    p.add_argument("--group-size", type=int, default=6)
    p.add_argument("--prompts-per-step", type=int, default=1)
    p.add_argument("--max-prompt", type=int, default=1536)
    p.add_argument("--max-completion", type=int, default=1024)
    p.add_argument("--prompt-tokens", type=int, default=1500, help="upper bound of synthetic prompt length")
    p.add_argument("--min-prompt-tokens", type=int, default=None, help="default: same as --prompt-tokens")
    p.add_argument("--gpu-mem-util", type=float, default=0.65)
    p.add_argument("--force-full-length", action="store_true", help="worst case: every completion runs to the cap")
    p.add_argument("--conversational", action="store_true", help="pass chat messages instead of templated strings")
    p.add_argument("--save-steps", type=int, default=10)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--max-baseline-mib", type=int, default=2500)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--arm", choices=["ontology", "binary", "shallow"], default=None,
                   help="wiring check with the real rewards and a dummy gold label instead of the toy reward")
    return p.parse_args()


class VramPoller(threading.Thread):
    """Device-wide VRAM via NVML, which also sees memory outside torch's allocator."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        pynvml.nvmlInit()
        self.handle = pynvml.nvmlDeviceGetHandleByIndex(0)
        self.peak_mib = self.used_mib()
        self.stop = threading.Event()

    def used_mib(self) -> int:
        return pynvml.nvmlDeviceGetMemoryInfo(self.handle).used // 1024**2

    def run(self) -> None:
        while not self.stop.wait(0.2):
            self.peak_mib = max(self.peak_mib, self.used_mib())


def build_prompts(tokenizer, n: int, low: int, high: int, conversational: bool, seed: int):
    """Synthetic prompts whose templated length lands just under a target in [low, high]."""
    rng = random.Random(seed)
    prompts, lengths = [], []
    for _ in range(n):
        target = rng.randint(low, high)
        body, text, ids = [], "", []
        while True:
            body.append(f"[{len(body):03d}] {rng.choice(EVENTS)}")
            messages = [{"role": "user", "content": INSTRUCTION + "\n".join(body)}]
            candidate = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True, enable_thinking=True
            )
            candidate_ids = tokenizer.encode(candidate, add_special_tokens=False)
            if len(candidate_ids) > target and ids:
                break
            text, ids, kept = candidate, candidate_ids, messages
        prompts.append(kept if conversational else text)
        lengths.append(len(ids))
    return prompts, lengths


def main() -> int:
    args = parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    poller = VramPoller()
    baseline_mib = poller.used_mib()
    if baseline_mib > args.max_baseline_mib:
        print(f"ABORT: {baseline_mib} MiB of VRAM already in use; someone else is on the GPU")
        return 2
    poller.start()
    started = time.time()
    random.seed(args.seed)

    use_vllm = args.backend == "vllm"
    load_kwargs = {}
    if use_vllm:
        load_kwargs = {"fast_inference": True, "gpu_memory_utilization": args.gpu_mem_util, "max_lora_rank": 32}
    model, tokenizer = FastLanguageModel.from_pretrained(
        # A local snapshot directory pins the commit even where the loader drops `revision`.
        model_name=snapshot_download(MODEL_ID, revision=MODEL_REVISION, local_files_only=True),
        use_exact_model_name=True,
        max_seq_length=args.max_prompt + args.max_completion,
        load_in_4bit=True,
        dtype=torch.bfloat16,
        **load_kwargs,
    )
    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        lora_alpha=32,
        lora_dropout=0,
        target_modules=TARGET_MODULES,
        use_gradient_checkpointing="unsloth",
        random_state=args.seed,
    )
    load_seconds = time.time() - started

    per_step = args.prompts_per_step
    low = args.min_prompt_tokens or args.prompt_tokens
    prompts, lengths = build_prompts(
        tokenizer, max(64, args.steps * per_step), low, args.prompt_tokens, args.conversational, args.seed
    )
    assert max(lengths) <= args.max_prompt, "TRL has no prompt truncation here; prompts must fit"

    seen: list[dict] = []
    rewards_log = args.out / "completion_samples.jsonl"

    def toy_reward(completions, **kwargs):
        scores = []
        for completion in completions:
            text = completion if isinstance(completion, str) else completion[-1]["content"]
            score = 0.5 * ("</think>" in text) + 0.5 * ("<answer>" in text and "</answer>" in text)
            scores.append(score - 0.0002 * len(text.split()))
        if len(seen) < 3:
            sample = {"type": type(completions[0]).__name__, "completion": completions[0]}
            seen.append(sample)
            with rewards_log.open("a") as fh:
                fh.write(json.dumps(sample) + "\n")
        return scores

    generation_kwargs = None
    if args.force_full_length:
        generation_kwargs = {"ignore_eos": True, "min_tokens": args.max_completion} if use_vllm else {
            "min_new_tokens": args.max_completion
        }

    completions_per_step = args.group_size * per_step
    config = GRPOConfig(
        output_dir=str(args.out / "checkpoints"),
        max_steps=args.steps,
        num_generations=args.group_size,
        per_device_train_batch_size=1,
        gradient_accumulation_steps=completions_per_step,
        max_completion_length=args.max_completion,
        loss_type="dr_grpo",
        scale_rewards="none",
        beta=0.02,
        learning_rate=1e-5,
        optim="paged_adamw_8bit",
        bf16=True,
        temperature=0.6,
        top_p=0.95,
        top_k=20,
        use_vllm=use_vllm,
        generation_kwargs=generation_kwargs,
        chat_template_kwargs={"enable_thinking": True} if args.conversational else None,
        logging_steps=1,
        save_steps=args.save_steps,
        save_total_limit=2,
        report_to="none",
        seed=args.seed,
    )

    metrics_path = args.out / "metrics.jsonl"
    step_seconds: list[float] = []

    class Recorder(TrainerCallback):
        last = None

        def on_step_begin(self, *a, **k):
            self.last = time.time()

        def on_step_end(self, a, state, control, **k):
            step_seconds.append(time.time() - self.last)

        def on_log(self, a, state, control, logs=None, **k):
            row = {"step": state.global_step, "vram_peak_mib": poller.peak_mib, **(logs or {})}
            with metrics_path.open("a") as fh:
                fh.write(json.dumps(row) + "\n")

    rewards, columns = [toy_reward], {"prompt": prompts}
    if args.arm:
        graphs = {"attack": load_attack_graph(ATTACK_BUNDLE)}
        rewards = reward_functions(args.arm, graphs)
        columns |= {"gold_id": ["T1059.001"] * len(prompts), "family": ["attack"] * len(prompts)}

    trainer = GRPOTrainer(
        model=model,
        processing_class=tokenizer,
        reward_funcs=rewards,
        args=config,
        train_dataset=Dataset.from_dict(columns),
        callbacks=[Recorder()],
    )

    rollouts: list[tuple[float, int]] = []
    generate = trainer._generate_single_turn

    def timed_generate(*a, **k):
        t0 = time.time()
        out = generate(*a, **k)
        rollouts.append((time.time() - t0, sum(len(ids) for ids in out[0])))
        return out

    trainer._generate_single_turn = timed_generate

    torch.cuda.reset_peak_memory_stats()
    checkpoints = list((args.out / "checkpoints").glob("checkpoint-*"))
    if args.resume and not checkpoints:
        print("ABORT: --resume given but no checkpoint found")
        return 2
    t_train = time.time()
    result = trainer.train(resume_from_checkpoint=True if args.resume else None)
    train_seconds = time.time() - t_train
    poller.stop.set()

    gen_seconds = sum(s for s, _ in rollouts)
    gen_tokens = sum(n for _, n in rollouts)
    timed = sorted(step_seconds[1:] or step_seconds)  # first step carries one-off compilation
    summary = {
        "args": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
        "model": f"{MODEL_ID}@{MODEL_REVISION}",
        "final_step": trainer.state.global_step,
        "train_loss": result.training_loss,
        "load_seconds": round(load_seconds, 1),
        "train_seconds": round(train_seconds, 1),
        "first_step_seconds": round(step_seconds[0], 2) if step_seconds else None,
        "median_step_seconds": round(timed[len(timed) // 2], 2) if timed else None,
        "mean_step_seconds": round(sum(timed) / len(timed), 2) if timed else None,
        "rollout_calls": len(rollouts),
        "rollout_seconds": round(gen_seconds, 1),
        "rollout_tokens": gen_tokens,
        "rollout_tokens_per_second": round(gen_tokens / gen_seconds, 1) if gen_seconds else None,
        "mean_completion_tokens": round(gen_tokens / (len(rollouts) * completions_per_step), 1) if rollouts else None,
        "prompt_tokens_min_max": [min(lengths), max(lengths)],
        "vram_baseline_mib": baseline_mib,
        "vram_peak_device_mib": poller.peak_mib,
        "torch_peak_allocated_mib": torch.cuda.max_memory_allocated() // 1024**2,
        "torch_peak_reserved_mib": torch.cuda.max_memory_reserved() // 1024**2,
    }
    name = f"summary_step{trainer.state.global_step}.json"
    (args.out / name).write_text(json.dumps(summary, indent=2) + "\n")
    print("SUMMARY " + json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
