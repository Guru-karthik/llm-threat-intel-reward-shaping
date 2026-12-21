"""Paired bootstrap over prompts."""

import numpy as np


def paired_bootstrap(a: list[float], b: list[float], resamples: int = 1000, seed: int = 42) -> dict:
    """Mean of a - b with a 95% percentile interval. Scores are per prompt and in the same order."""
    if len(a) != len(b) or not a:
        raise ValueError("paired scores must be non-empty and of equal length")
    diff = np.asarray(a, dtype=float) - np.asarray(b, dtype=float)
    picks = np.random.default_rng(seed).integers(0, len(diff), size=(resamples, len(diff)))
    low, high = np.percentile(diff[picks].mean(axis=1), [2.5, 97.5])
    return {"delta": float(diff.mean()), "ci_low": float(low), "ci_high": float(high), "n": len(diff)}
