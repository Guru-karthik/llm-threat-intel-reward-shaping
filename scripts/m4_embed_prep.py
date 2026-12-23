"""Write the texts for the stage 2b embedding check: test items and pool candidates (main environment, CPU)."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from m4_dedup import load_nvd, test_items  # noqa: E402
from m4_pools import procedures  # noqa: E402


def main():
    out = ROOT / "outputs/m4_draft"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "embed_inputs.jsonl", "w") as f:
        for k, (source, text, _) in enumerate(test_items()):
            f.write(json.dumps({"kind": "test", "id": f"test-{k}", "source": source, "text": text}) + "\n")
        for cid, text, _ in load_nvd():
            f.write(json.dumps({"kind": "nvd", "id": cid, "text": text}) + "\n")
        for p in procedures():
            f.write(json.dumps({"kind": "attack", "id": p["id"], "text": p["text"]}) + "\n")
    print("written", out / "embed_inputs.jsonl")


if __name__ == "__main__":
    main()
