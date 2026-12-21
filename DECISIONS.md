# Decisions

Format: decision, reason, date. "Open" items need the project owner's call.

## 2026-12-20 (M0, M1)

| # | Decision | Reason |
|---|---|---|
| D1 | `vllm==0.33.0`, not the newest 0.35.0. | 0.34+ requires `huggingface_hub>=2`; Unsloth 2026.12.13 and TRL 1.20.0 cannot resolve with it. |
| D2 | torch/torchvision/torchaudio from PyPI (2.14.0 / 0.29.0 / 2.11.0), no custom wheel index. | The PyPI torch 2.14.0 wheel is already a CUDA 13.0 build with `sm_120` kernels, and matches vLLM 0.33.0's pins. Brief asks for CUDA 12.8+. |
| D3 | New project `.venv`; existing environments untouched. | Instruction from the project owner. |
| D4 | Model downloaded fresh into the default HF cache. | No cached copy of `Qwen/Qwen3-4B` existed. |
| D5 | `use_exact_model_name=True` when loading. | Otherwise Unsloth may substitute its own pre-quantized repo for the pinned one. |
| D6 | TRL settings: `loss_type="dr_grpo"`, `scale_rewards="none"`. | Both exist in TRL 1.20.0 (`False` is mapped to `"none"`). |
| D7 | Tracking is local JSONL only. | W&B is outside the network allowlist. |
| D8 | Phase 1 training data: nothing dated after April 2025. | Plan rule, not restated in the brief. |
| D9 | Sources outside the allowlist (medium.com crosswalk, arxiv.org) are not fetched without asking. | Brief rule 3. |
| D10 | `ziglang` in the venv serves as the C compiler (`scripts/zig-cc`). | No system compiler or libc headers, and installing them needs sudo. |
| D11 | `vllm-bnb-plugin==0.0.3` pinned. | Unsloth needs it for 4-bit rollouts and had installed it unpinned. |
| D12 | Load from the local snapshot directory of the pinned commit. | Unsloth's loader drops the revision in one lookup. |

## Conflicts and ambiguities logged

| # | Item | Current handling | Settle by |
|---|---|---|---|
| C1 | Temporal split asks for post-May-2025 threat reports; scraping third-party report sites is banned. | Use NVD CVEs and ATT&CK v19/v20 text only unless told otherwise. Open. | M4 |
| C2 | ATT&CK crosswalk link is on medium.com; Minerva numbers are on arxiv.org. Neither is allowlisted. | Ask before fetching. Open. | M3 / M4 |
| C3 | B'' gives a sub-technique predicted for a parent ground truth 0.5; C gives 0.4. C is not simply "B'' plus multi-hop credit". | Implement as specified unless changed. Open. | M2 |
| C4 | One primary ID per answer does not fit CTIBench `ate` (multi-label), `mcq` or `vsp`. | Per-task parsers, to be proposed with the answer schema. Open. | M2 / M3 |
| C5 | Brevity limit of 750 counts words; with a 1024-token cap the length penalty rarely fires. | Implement as specified unless changed. Open. | M2 |
| C6 | Hardness pruning does not define "success". | Assume exact match. Open. | M7 |
| C7 | TRL 1.20.0 has no `max_prompt_length` option. | Enforce the 1536-token prompt limit when datasets are built, and assert it. | M4 |
| C8 | Plan's micro-batch 1 with grad accumulation 8 cannot hold groups of G=6 (8 is not a multiple of 6). | Accumulate G × prompts-per-step completions. Prompts per step is proposed in the M1 report. Open. | M1 gate |
| C9 | TRL applies warmup plus linear decay by default; the brief fixes LR 1e-5 but no schedule. | Set it explicitly, identical across arms. Open. | M7 |
| C10 | 96% of untrained-model completions hit the 1024 cap. | Propose a larger evaluation cap and length-filtered SFT traces. Open. | M1 gate / M5 |
| C11 | Importance-sampling correction between vLLM and training log-probs is on by default. | Keep, identical across arms, and report it. Open. | M7 |
