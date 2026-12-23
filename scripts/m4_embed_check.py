"""M4 dedup stage 2b: sentence-embedding near-duplicate check of pool candidates against the test items.

Runs in the separate `.venv-embed` environment (sentence-transformers and torch only), on the GPU when it is free.
Model: sentence-transformers/all-MiniLM-L6-v2 at a pinned commit. Counts pool candidates whose most similar test
item has cosine similarity >= 0.85, 0.90 and 0.95, and writes the ids at the proposed threshold (0.90) to
outputs/m4_draft/stage2b_flags.json, which `m4_pools.py` reads. Nothing is removed from a frozen pool.
"""

import json
from pathlib import Path

import torch
from sentence_transformers import SentenceTransformer

ROOT = Path(__file__).resolve().parents[1]
MODEL, REVISION = "sentence-transformers/all-MiniLM-L6-v2", "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
THRESHOLDS, PROPOSED = (0.85, 0.90, 0.95), 0.90


def main():
    rows = [json.loads(line) for line in open(ROOT / "outputs/m4_draft/embed_inputs.jsonl")]
    model = SentenceTransformer(MODEL, revision=REVISION, device="cuda" if torch.cuda.is_available() else "cpu")
    emb = model.encode(
        [r["text"] for r in rows],
        batch_size=256,
        normalize_embeddings=True,
        convert_to_tensor=True,
        show_progress_bar=False,
    )
    is_test = torch.tensor([r["kind"] == "test" for r in rows], device=emb.device)
    tests, pool = emb[is_test], emb[~is_test]
    pool_rows = [r for r in rows if r["kind"] != "test"]
    best = torch.cat([(pool[i : i + 4096] @ tests.T).max(dim=1).values for i in range(0, len(pool), 4096)]).cpu()
    print(f"model {MODEL}@{REVISION}; device {emb.device}; test items {len(tests)}; pool candidates {len(pool)}")
    for kind in ("nvd", "attack"):
        sims = [best[i].item() for i, r in enumerate(pool_rows) if r["kind"] == kind]
        print(kind, len(sims), {f">={t}": sum(s >= t for s in sims) for t in THRESHOLDS})
    flags = {
        kind: [r["id"] for i, r in enumerate(pool_rows) if r["kind"] == kind and best[i].item() >= PROPOSED]
        for kind in ("nvd", "attack")
    }
    (ROOT / "outputs/m4_draft/stage2b_flags.json").write_text(json.dumps(flags))
    print(f"flagged at {PROPOSED}: nvd {len(flags['nvd'])}, attack {len(flags['attack'])}")


if __name__ == "__main__":
    main()
