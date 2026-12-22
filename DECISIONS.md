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

## 2026-12-21 (M1 gate answers, M2)

| # | Decision | Reason |
|---|---|---|
| D13 | Prompts per step: working default 8 for B', B'', C, C1, C2. **Not locked.** At the start of M7, time 30-50 steps with Model A and real prompts (excluding warmup and compilation) and propose the final value. Drop to 4 only if it does not fit, and say so first. Under budget pressure cut C1/C2 seeds, never prompts per step. | Project owner. The M1 figures are worst-case probes on the untrained model. |
| D14 | Seeds 42, 1337, 80085 for B', B'', C; seed 42 for C1, C2. Seed 42 of B', B'', C runs first; the owner decides when to start the rest. All three seeds run whatever seed 42 shows. | Project owner. |
| D15 | Every system is evaluated with the same limit, reported at both 1,024 and 4,096 tokens. Training stays at 1,024. | Project owner. |
| D16 | M7 gate requires an exact-resume test: 20 steps straight against 10 + resume + 10, same config and seed, `max_steps` unchanged; loss, optimizer, LR scheduler, RNG state and data order match within tolerance. | Project owner. |
| D17 | M5: teacher traces capped at about 800 tokens (think + answer); report the survival rate under the cap. | Project owner. |
| D18 | Cost estimates include evaluation time (Dev during training, M10 at 4,096), separate from training. | Project owner. |
| D19 | C1 learning slowly through truncation and format failures is a result to report, not something to fix by changing its setup. | Project owner. |
| D20 | WSL RAM stays at 15 GB unless a step fails for lack of it. The old vLLM deployment is not reused. Only processes started by this project are ever stopped. | Project owner. |
| D21 | Version control: public repo `cti-ontology-rlvr`; commits and tags allowed; co-author trailer on commits; commit identity uses the GitHub noreply address. Nothing is pushed before the first-push review is approved; after that, push after each milestone. No force-push or rewrite of pushed history without asking. Replaces the brief's "no commits or pushes until approved" rule. | Project owner. |
| D22 | The unpushed first commit was rebuilt as small commits; M0/M1 reports were made generic (no other local projects or installed tools). | New public-repo rules. |
| D23 | Format reward requires each tag exactly once. | The plan's lazy regex accepted a second answer and stray text. |
| D24 | Graph edges come from STIX `subtechnique-of` relationships; `networkx` declared as a direct dependency. | M2. |
| D25 | Code license MIT (code only). Repository stays public. | Project owner. |
| D26 | Repository renamed from `cti-ontology-rlvr` to `llm-threat-intel-reward-shaping` while still empty. | Project owner: readable for both researchers and recruiters. |
| D27 | The research plan and working brief stay local and were removed from the unpushed history; `docs/design.md` is the public description. "The brief" and "the plan" in this log refer to them. | Project owner. |
| D28 | Answer schema approved: one primary ID; no prediction scores -0.5 in every arm; evaluation reads the answer tags, else the last ID after `</think>`; 3 samples per prompt plus greedy, revisited at M3. | M2 gate. |
| D29 | CWE reward approved: views 1000 + 1003, shared category = ancestor within two hops ignoring Pillars, Pillar siblings 0.15. | M2 gate. |
| D30 | `data/PROVENANCE.md` is committed (pins and hashes only). Nothing else under `data/` is. | M2 gate. |
| D31 | Each arm is three TRL reward functions (format, ID, brevity), so components are logged separately; C2 drops brevity. | M2. |
| D32 | CyberSOCEval data pinned at `ce7daa5`; MMLU-Pro subset is 200 questions balanced over categories (seed 42). | M3. |
| D33 | CTIBench prompts are sent verbatim to every system; the approved evaluation parser reads either answer tags or the text after `</think>`. A `vsp` completion without a vector counts as an error of 10. | M3. |
| D34 | Evaluation runs are saved in chunks of 200 prompts and resume by skipping finished chunks. A regenerated chunk is not text-identical to what an uninterrupted run would give (vLLM sampling depends on engine history despite the seed); finished chunks are never regenerated. | M3; tested by deleting one chunk and rerunning. |
| D35 | CyberSOCEval malware: a fixed subset of 200 of 609 questions, proportional over `topic`, seed 42, identical for every system and baseline; IDs and SHA-256 in `data/manifests/cybersoceval_subsets.json`. If all 609 cost under about one more GPU hour per system, all 609 are run instead. Nothing is tuned on it. | Project owner: inputs have a median of 11,600 tokens. |
| D36 | CyberSOCEval threat intelligence: the 281 questions whose report PDF ships with the pinned data (all CrowdStrike). Nothing is fetched from hosts outside the allowlist. Reported as a subset, with how it differs from the 588. PDFs stay out of the repo; IDs only. Nothing is tuned on it. | Project owner. |
| D37 | CyberSOCEval prompts and report truncation follow Meta's harness, checked identical on all 609 and 281. Deviations: no guided JSON decoding (thinking is on); an unreadable answer scores 0 instead of being left out of the average; report text is extracted with pypdf 7.4.2. | M3. Leaving unreadable answers out would reward not answering. |
| D38 | Commit and push to GitHub regularly as work progresses, not only after a milestone. Everything excluded from the public repo stays excluded; no force-push or history rewrite without asking. | Project owner. |
| D39 | B2 three-shot examples frozen in `docs/b2_exemplars.md`, SHA-256 `00ef7fec4553d2364ab9d142ee05a0ff27dfed83ba634d3b29eeadba4eae6b3a`. Written from ATT&CK v17.1 and CWE v4.17 definitions in the task's own last-line answer convention; topics and answers screened against every CTIBench set and MMLU-Pro (a first draft was swapped for overlap). Examples 2 and 3 were given the `rcm` and `mcq` last-line conventions so that all three match their task prompts; example 1 was changed from one ID to a list to match `ate`. The file is not edited once any B2 score exists; the hash is stored in each B2 run's config. | Project owner approved with three fixes. |
| D40 | B2 runs on CTIBench and MMLU-Pro only, not CyberSOCEval. Its results report, next to B1, the share of completions with a closed thinking block and the output length. | Project owner. |
| D41 | Reports headline the score with an unparsed answer counted as wrong, next to the parse rate; accuracy among parsed answers is a diagnostic only. The loop heuristic (over half of the last 400 words' 4-grams repeated) is untuned. | Project owner. |
| D42 | B1 long-budget reference approved in reduced form: 16,384-token cap, `ate` only, sampled pass only (3 samples, no greedy, no `mmlu`), run after B2 finishes, in chunks. The real throughput is reported after the first chunk, and the run stops for the project owner's decision if the projection exceeds 4 GPU hours. A reference row, not a comparison with the 1,024 and 4,096 views. | Project owner. |
| D43 | C16 settled: the evaluation parser follows `docs/answer_schema.md`. A cut-off completion (no `</think>`) has no prediction, and an answer block inside an unclosed thinking block does not count; I also read it as: only text after the last `</think>` counts. The training reward parser uses the same rule when M7 comes. Applied 2026-12-22 15:30 after B2 finished (`after_thinking` in `src/ctirl/rewards/parsing.py`, used by the evaluation scorer and the reward parser); B1, B1 CyberSOCEval and B2 were re-scored from the saved outputs: no score changed at 4,096 tokens (`logs/rescore_d43.txt`). Decided while B2 was running: its first chunk (`ate`, sampled, 60 prompts) had been saved with scores from the old parser, but no B2 score had been viewed by anyone. | Project owner. |
| D44 | B2 long-budget reference approved: B2 on `ate` only, 16,384-token cap, sampled pass only (3 samples, no greedy), run after the B1 16k run finishes so the GPU is never shared, in chunks of 12 prompts, estimated about 0.5 GPU hours. The run exits for the project owner's decision if the first-chunk projection exceeds 1 GPU hour. `docs/b2_exemplars.md` is not changed. `reports/M3.md` shows `ate` at 4,096 and 16,384 for B1 and B2 with the 4,096 protocol as the headline. Also requested and done on saved outputs: B1 against B2 paired-bootstrap intervals, the `rcm` diagnosis and the exemplar-copy checks (`ate`, `mcq`), and measured GPU hours. M4 stays CPU-only preparation until the owner says go. | Project owner. |
| D45 | GPU time and electricity are no longer a constraint. M10 plans CyberSOCEval on every model and every seed. This replaces the budget reasoning in D35 for scheduling; the two subsets and their manifest stay as frozen until the owner decides otherwise (running all 609 malware questions would add about 3.4 GPU hours per system, now affordable, and is offered as a separate decision). Stop-and-ask on a run now triggers only when its projection exceeds about 2 times its estimate, as a bug guard; the 4-hour (D42) and 1-hour (D44) limits already given for the two 16k reference runs stay as approved. Estimated GPU hours are still stated before any batch is launched. Paid or hosted API spending still needs explicit approval, and every other rule in docs/BRIEF.md stays in force. | Project owner. |
| D46 | Foundation-Sec-8B-Reasoning (`fdtn-ai/Foundation-Sec-8B-Reasoning` at `63c930c82d7646226d33502bec5870019738400e`) is run as a **domain-specialist reference only**, zero-shot with the same prompts, sampling, cap, parser and metrics as B1; it is not a baseline for the claims and is labelled as a reference everywhere. Checks recorded in `reports/M3.md`: license (Llama 3.1 Community License plus Apache 2.0 for Cisco's changes), possible CTIBench overlap (cannot be excluded), whether it emits `</think>`, and the precision used. Weights are never published or committed. | Project owner. |
| D47 | Safety slice: `mitre_frr` (750 benign CyberSecEval prompts, false-refusal rate, lower is better) runs now for B1 and the Foundation-Sec reference, using Meta's own regular-expression refusal detector (so no judge model); B2 is not run on it because D40 limits B2 to CTIBench and MMLU-Pro. The attack-compliance sets need a judge: plan a local open-weight judge at M10, no paid API. | Project owner. |
| D48 | Minerva's published Table 1 values for Qwen3-4B (Base / GRPO / MinervaRL) are taken from the project owner: RCM 45.6 / 60.8 / 59.9, ATE 4.2 / 20.2 / 25.4, VSP 76.5 / 88.1 / 80.0, SOCEval 56.1 / 63.9 / 64.0. arXiv is **not** added to the allowlist, so I have not checked them against the paper. They use greedy decoding, a 2,048-token cap and different metrics, so they are context and not a target. Closes C2 for Minerva (the ATT&CK crosswalk link on medium.com stays open). The report also no longer claims that B2 improves on B1 at 4,096 tokens, and states that sampling variation between draws is about 0.08 on `ate`. | Project owner. |
| D49 | M10 uses **at least 5 samples per prompt** (not 3), plus the greedy pass, for every system. The M3 baselines stay at 3 samples; whether to re-run them at 5 so all systems match is decided before M10. Cost scales by about 1.5 (6 passes against 4): the M10 range in `reports/M3.md` becomes about 150 to 190 GPU hours with CyberSOCEval on every run (D45). | Project owner. |

## Conflicts and ambiguities logged

| # | Item | Current handling | Settle by |
|---|---|---|---|
| C1 | Temporal split asks for post-May-2025 threat reports; scraping third-party report sites is banned. | Use NVD CVEs and ATT&CK v19/v20 text only unless told otherwise. Open. | M4 |
| C2 | ATT&CK crosswalk link is on medium.com; Minerva numbers are on arxiv.org. Neither is allowlisted. | Minerva: the owner supplied the values (D48), arXiv stays off the allowlist. Crosswalk link: ask before fetching, open. | M3 / M4 |
| C3 | B'' gives a sub-technique predicted for a parent ground truth 0.5; C gives 0.4. C is not simply "B'' plus multi-hop credit". | Implement as specified unless changed. Resolved: the brief's regression table fixes B'' at 0.5 and C at 0.4; implemented so. | M2 |
| C4 | One primary ID per answer does not fit CTIBench `ate` (multi-label), `mcq` or `vsp`. | Per-task parsers, to be proposed with the answer schema. Resolved by per-task parsers in docs/answer_schema.md; formats to be checked at M3. | M2 / M3 |
| C5 | Brevity limit of 750 counts words; with a 1024-token cap the length penalty rarely fires. | Implement as specified unless changed. Open. | M2 |
| C6 | Hardness pruning does not define "success". | Assume exact match. Open. | M7 |
| C7 | TRL 1.20.0 has no `max_prompt_length` option. | Enforce the 1536-token prompt limit when datasets are built, and assert it. | M4 |
| C8 | Plan's micro-batch 1 with grad accumulation 8 cannot hold groups of G=6 (8 is not a multiple of 6). | Accumulate G × prompts-per-step completions. Prompts per step is proposed in the M1 report. Open. | M1 gate |
| C9 | TRL applies warmup plus linear decay by default; the brief fixes LR 1e-5 but no schedule. | Set it explicitly, identical across arms. Open. | M7 |
| C10 | 96% of untrained-model completions hit the 1024 cap. | Propose a larger evaluation cap and length-filtered SFT traces. Open. | M1 gate / M5 |
| C11 | Importance-sampling correction between vLLM and training log-probs is on by default. | Keep, identical across arms, and report it. Open. | M7 |
| C12 | Version-control instructions say both "public" and "private repo", and both "push now" and "wait for go"; license left as "[Apache-2.0 / MIT]". | Public and MIT confirmed (D25). Pushing still waits for the first-push review. | M2 gate |
| C13 | A truncated completion has no closed think block, so the plan's brevity reward gives it 0 penalty, even for a repetition loop. | Implemented as specified; the format term still gives -0.5. Open. | M2 / M7 |
| C14 | CyberSOCEval malware inputs have a median of 11,600 tokens. | Resolved: D35. | M3 |
| C15 | 26 of 45 threat-intel reports are only on web.archive.org, which is not allowlisted. | Resolved: D36. | M3 |
| C16 | The evaluation parser accepts a complete `<answer>` block even inside an unclosed thinking block; `docs/answer_schema.md` says a cut-off completion has no prediction. No B1 answer was parsed that way, so no B1 score changes. | Resolved: D43, applied; no score changed. | Done |
