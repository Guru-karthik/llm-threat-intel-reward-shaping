# Study design

What is being tested and how. Status is tracked in `reports/`, individual choices in `DECISIONS.md`. Nothing here is a result.

## Question

Mapping security text to MITRE ATT&CK techniques or CWE weaknesses has a natural notion of "nearly right": a parent technique, a sibling, a related weakness. Does rewarding that closeness during reinforcement learning train a 4B model better than rewarding exact matches only, or than giving credit for the direct parent or child only?

## Compared arms

All reinforcement-learning arms start from the same supervised checkpoint and use the same prompts, hyperparameters and seeds. **Only the reward for a valid, non-exact ID differs.**

| Arm | Exact | Parent / child | Sibling | Shared tactic or category | Unrelated | Invalid ID |
|---|---|---|---|---|---|---|
| B' (binary) | +1.0 | 0.0 | 0.0 | 0.0 | 0.0 | -0.5 |
| B'' (shallow) | +1.0 | +0.5 | 0.0 | 0.0 | 0.0 | -0.5 |
| C (ontology) | +1.0 | +0.5 / +0.4 | +0.15 | +0.05 | 0.0 | -0.5 |

Every arm adds the same format reward and brevity penalty. The CWE version of this table is in `docs/cwe_reward_proposal.md`, and the answer format in `docs/answer_schema.md`.

Other systems: the model before training (zero-shot and 3-shot), the supervised checkpoint alone, a domain model as an external reference, and two ablations (no supervised start; no brevity penalty).

## Training

- Base: `Qwen/Qwen3-4B`, pinned by commit, 4-bit with LoRA adapters.
- Supervised start on reasoning traces from an open-weight teacher, kept only if well formed and exactly correct.
- Then GRPO in its Dr. GRPO form (no per-group standard-deviation scaling, no per-response length normalisation).
- Seeds 42, 1337 and 80085 for B', B'' and C; one seed for the ablations.
- One 16 GB consumer GPU.

## Data

- Training ontology: ATT&CK v17.1 and a CWE release from the same period. Training text comes from NVD vulnerability descriptions and ATT&CK procedure examples.
- Separate pools for supervised training, reinforcement learning, validation and a held-out reserve.
- Deduplication against the benchmark test sets by shared identifiers and near-duplicate text.
- A later-dated split tests newer CVEs and the restructured taxonomy of ATT&CK v19 and v20.

## Evaluation

- CTIBench and CyberSOCEval (both CyberSOCEval tasks on fixed subsets, see the README), the later-dated split, a general-knowledge subset and a safety subset, plus latency.
- Accuracy, rate of invalid IDs, format compliance, and whether details cited in the reasoning appear in the input.
- Paired bootstrap with 1,000 resamples. A difference counts only if the lower bound of its 95% interval is above zero.

## Safeguards

- Test sets are frozen with hashes and are never used for tuning or model selection.
- Decisions are made on the validation pool.
- Negative and null results are reported as they are.
