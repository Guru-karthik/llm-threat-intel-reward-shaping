# M1: environment bring-up and Week 1 profile (GATE)

Date: 2026-12-20. Model: `Qwen/Qwen3-4B` @ `1cfa9a7208912126459214e8b04321603b3df60c`. GPU: RTX 5070 Ti 16 GB.

## Result
- Unsloth + vLLM colocation **works** in one process. The HF-generate fallback was not needed and not tested.
- The planned setup (G=6, prompt 1536, completion 1024, `gpu_memory_utilization=0.65`) fits, with a 12.6 GB device peak.
- A 500-step run takes about **15.4 h at 8 prompts per step**, or 7.8 h at 4.
- **96% of untrained-model completions hit the 1,024-token cap** (see "Findings").

## Versions
torch 2.14.0 (CUDA 13.0, `sm_120`), vLLM 0.33.0, `vllm-bnb-plugin` 0.0.3, Unsloth 2026.12.13, TRL 1.20.0, transformers 5.18.0, PEFT 0.22.0, bitsandbytes 0.51.0, `ziglang` 0.17.1. Full list in `uv.lock`; `logs/check_env.log`.

## Configuration measured
4-bit NF4 + LoRA r=16, alpha=32, seven target modules, Unsloth gradient checkpointing, `paged_adamw_8bit`, `loss_type="dr_grpo"`, `scale_rewards="none"`, beta 0.02, LR 1e-5, rollout temperature 0.6 / top_p 0.95 / top_k 20, one completion per micro-batch, accumulation = G × prompts per step. Prompts are synthetic; the reward is a toy.

## Commands
```
export HF_HUB_OFFLINE=1
.venv/bin/python scripts/smoke_grpo.py --out outputs/smoke --steps 25 --min-prompt-tokens 400 --save-steps 25
.venv/bin/python scripts/smoke_grpo.py --out outputs/smoke --steps 50 --min-prompt-tokens 400 --save-steps 25 --resume
scripts/m1_probes.sh
.venv/bin/python scripts/smoke_grpo.py --out outputs/probe_g6_p4 --steps 4 --prompts-per-step 4 --force-full-length --save-steps 1000
.venv/bin/python scripts/template_check.py
```
Logs: `logs/smoke_{a,b}.log`, `logs/probe_*.log`. Metrics: `outputs/*/metrics.jsonl`, `outputs/*/summary_step*.json`.

## Profile
Median step time excludes the first step. Probes other than the smoke run are short (3 or 4 steps) and force every completion to 1,024 tokens with 1,480 to 1,500-token prompts.

| Run | G | Prompts/step | `gpu_mem_util` | Steps | s/step | Rollout tok/s | Device peak MiB | Torch peak alloc MiB |
|---|---|---|---|---|---|---|---|---|
| smoke (natural length, prompts 427 to 1491) | 6 | 1 | 0.65 | 50 | 27.7 to 28.0 | 273 to 275 | 12,523 | 9,921 |
| probe_g6_p4 | 6 | 4 | 0.65 | 4 | 56.2 | 846 | 12,332 | 9,925 |
| probe_g6_p8 | 6 | 8 | 0.65 | 4 | 110.5 | 861 | 12,577 | 9,926 |
| probe_g16 | 16 | 1 | 0.65 | 3 | 44.5 | 611 | 12,232 | 9,923 |
| probe_g8_util80 | 8 | 1 | 0.80 | 3 | 32.5 | 347 | 14,619 | 12,164 |

- Device peak includes about 1.4 GB used by the Windows desktop before each run.
- **Working `gpu_memory_utilization`: 0.65.** 0.80 also ran but leaves only 1.7 GB of headroom.
- **Max feasible G: at least 16** at 1 prompt per step. Larger values were not probed.
- First step costs 40 to 123 s (kernel compilation). Model load takes 20 to 60 s once caches exist (173 s the first time).
- Host RAM: 8.8 GiB used and 1.5 GiB of swap in one mid-run snapshot (not a peak measurement).

### Wall clock per run (extrapolated from the table, excluding evaluation)
| Prompts/step | 500 steps | 1,000 steps (C1) | Prompts seen in 500 steps |
|---|---|---|---|
| 1 | 3.9 h | 7.8 h | 500 |
| 4 | 7.8 h | 15.6 h | 2,000 |
| 8 | 15.4 h | 30.7 h | 4,000 |

Real prompts and post-SFT completions will probably be shorter, so these lean toward upper bounds.

## Smoke run checks
- 50 of 50 steps, loss and gradient norm finite throughout.
- Resumed from `checkpoint-25` and ran steps 26 to 50. Caveat: I raised `max_steps` from 25 to 50 on resume, which changed the LR schedule (LR was 0 at step 26). This proves loading and continuing, **not** an identical trajectory. An exact-resume test with fixed `max_steps` is due before M7.
- KL mean 0.0009; no step had a zero-variance reward group. Toy-reward values say nothing about learning.

## Chat template and completion text
| Setting | `apply_chat_template(..., add_generation_prompt=True)` |
|---|---|
| `enable_thinking=True` | `'<\|im_start\|>user\n…<\|im_end\|>\n<\|im_start\|>assistant\n'` |
| `enable_thinking=False` | `'…<\|im_start\|>assistant\n<think>\n\n</think>\n\n'` |

As the brief expected: with thinking on, the model writes `<think>` itself.

| Prompt format | What the reward function receives |
|---|---|
| Templated string (used in the smoke run) | `str`, starting `'<think>\nOkay, …'` |
| Chat messages | `[{"role": "assistant", "content": "<think>\nOkay, …"}]` |

`<|im_end|>` is stripped (TRL decodes with `skip_special_tokens=True`; checked with the tokenizer). `<think>`, `</think>` and `<answer>` are ordinary tokens and are kept. So `reward_format`'s `^<think>…</answer>$` anchoring applies to the completion as written.

## Findings that affect later milestones
1. **Length cap.** The smoke run's completions averaged 1,017 tokens and 96% were cut off, so most never reach an answer. These are synthetic prompts, but the effect is large.
   - B1/B2 evaluation needs a larger `max_new_tokens` (I propose 4,096), or the baselines are penalised for truncation.
   - SFT traces must end well under 1,024 tokens (M5 should filter by length).
   - C1 (no SFT) may get little signal at 1,024.
2. **Importance-sampling correction is on by default** (vLLM rollout vs training log-probs; weight mean 1.000, sd 0.04, nothing rejected). It is part of the loss and must be stated in the paper. I suggest keeping it, identical across arms.
3. **TRL's default schedule** is a short warmup then linear decay. The brief fixes the LR but not the schedule; M7 should set it explicitly.
4. **TRL 1.20.0 has no `max_prompt_length`.** The limit has to be enforced when datasets are built.

## 8B feasibility (estimate, not measured)
Probably feasible with G=4 and `gpu_memory_utilization=0.55`, at roughly 1.7 to 2 times the 4B step time (about 26 to 31 h per 500 steps at 8 prompts per step). Larger weights and activations reduce the headroom. A 30-minute probe should come before any M9 decision.

## Recommended seed budget (your decision)
**Recommendation: 8 prompts per step.** It matches the plan's accumulation of 8 (read as 8 prompts) and covers a 3k to 4k pool about once in 500 steps.

| Runs | Seeds | GPU h at 8 prompts | GPU h at 4 prompts |
|---|---|---|---|
| B', B'', C | 42, 1337, 80085 | 138 | 70 |
| C1 (1,000 steps) | 42 | 31 | 16 |
| C2 | 42 | 15 | 8 |
| **Phase 1 total** | | **184 (7.7 days)** | **94 (3.9 days)** |
| Optional LR check: 2 extra LRs × 3 arms, seed 42 | | +92 | +47 |

Phase 2 is much less certain: about 30 to 40 h for 2A (2 to 3 iterations) and 200 to 500 h for 2B with its controls, at 4 prompts per step. It depends on the step counts chosen, and SFT time is unmeasured. Revisit at M13.

Long runs need Windows not to sleep or restart, and nothing else on the GPU.

## Existing vLLM: reuse for evaluation?
**Recommendation: no.** It is an older 0.32.0 deployment outside this lockfile. The project's vLLM 0.33.0 already runs the pinned model.

## What failed, and fixes
| Failure | Fix |
|---|---|
| Loader could not find the model offline (it looks up without the revision) | Pass the local snapshot directory of the pinned commit |
| vLLM start: `Failed to find C compiler` (no system gcc or libc headers) | `ziglang` in the venv, via `scripts/zig-cc` |
| Unsloth installed `vllm-bnb-plugin` into the venv by itself | Pinned in `pyproject.toml` |

FlashInfer is disabled (no CUDA toolkit); vLLM falls back to FlashAttention and the PyTorch sampler.

## Open questions for the gate
1. Prompts per step: 8 (recommended) or 4?
2. Seed plan as in the table?
3. Larger evaluation cap for baselines (4,096) alongside the 1,024 training cap?
4. Approve the first git commit?

## Next (after "go")
M2: reward functions and tests, plus `docs/answer_schema.md` and the CWE reward proposal for your approval.
