# Answer schema (PROPOSED, waiting for approval)

Implemented for review in `src/ctirl/rewards/parsing.py`, tested in `tests/test_parsing_proposed.py`, **not wired** into any reward.

## Training output (SFT, GRPO, all arms)

```
<think>
free-text reasoning
</think>

<answer>T1059.001</answer>
```

- One primary ID. ATT&CK tasks: `T\d{4}(\.\d{3})?`. CWE tasks: `CWE-\d+`. The task decides the family.
- The primary ID is the **first** ID of that family inside the answer block. `T1059.001: Command and Scripting Interpreter` parses. Listing several IDs earns nothing extra.
- Exactly one `<answer>` block, otherwise there is no prediction.
- Matching is case-insensitive and ignores surrounding whitespace. `T1059.0011` and `T10590` parse as nothing (they are not shortened to a real ID).
- Thinking mode is on in SFT data, rollouts and evaluation.

## Reward when there is no prediction

The plan does not say. Proposal: ontology / binary / shallow term = **-0.5** (same as an invalid ID), identical in all arms.

| Completion | Format | ID term | Total before brevity |
|---|---|---|---|
| well formed, exact | +0.5 | +1.0 | +1.5 |
| well formed, valid but unrelated | +0.5 | 0.0 | +0.5 |
| well formed, invented ID | +0.5 | -0.5 | 0.0 |
| truncated at the cap | -0.5 | -0.5 | -1.0 |

With 0.0 instead, not answering would score the same as a valid wrong answer and better than a bad guess.

A completion with a broken format but exactly one answer block still has its ID scored; the format term carries the penalty.

## Format reward (implemented; tighter than the plan's regex)

The plan's lazy regex accepted `<think>a</think><answer>x</answer> or <answer>y</answer>` (+0.5), and stray text before a second `</think>`. The implementation also requires each tag exactly once. With thinking off (not used by the project) the completion must be the answer block only, because the template pre-fills the think block into the prompt.

## Evaluation

**Parser.** Recommended: use the answer block if there is exactly one; otherwise take the **last** ID of the family after `</think>`. Same rule for every system. Format compliance is reported as its own column. Reason: B1 and B2 should not lose taxonomy accuracy only for omitting tags. A truncated completion (no `</think>`) has no prediction. The training reward stays strict.

**Token limits.** Generate once with a 4,096 cap. Score the 1,024 view from the first 1,024 tokens of the same output. With sampling, that prefix has the same distribution as a 1,024-capped generation, so both reports cost one run.

**Sampling seeds and Top-3.** Each system generates **N samples per prompt** with the recommended settings (T=0.6, top_p=0.95, top_k=20, min_p=0), plus one greedy pass as the secondary column.
- Top-1: share of the N samples whose primary ID is exact, averaged per prompt (the paired bootstrap resamples prompts).
- Top-3: the three most frequent primary IDs across the N samples (ties: earliest sample first). Gold among them counts as a hit.
- Proposed N = 3 (N = 5 gives a finer Top-3 at 1.5 times the evaluation cost; see the M2 report).

Training and evaluation use the same single-ID prompt; no separate top-3 prompt.

## Per-task parsers for benchmarks

Task formats below are from memory and will be checked against the dataset files at M3.

| Task | Expected answer | Rule |
|---|---|---|
| CTIBench `rcm` | one CWE ID | primary-ID rule |
| CTIBench `ate` | several main technique IDs | all distinct ATT&CK IDs in the answer block, sub-techniques mapped to their parent; set scoring |
| CTIBench `mcq` | one option letter | last standalone option letter in the answer block |
| CTIBench `vsp` | CVSS v3.1 vector | first `CVSS:3.1/...` vector in the answer block |

## Decisions for you

1. No prediction scores -0.5 in all arms? (recommended: yes)
2. Evaluation parser: tag first, else last ID after `</think>` (recommended), or strict tags only?
3. N = 3 (recommended) or 5?
