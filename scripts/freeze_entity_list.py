"""Hash the approved extended entity list and write data/manifests/entity_list.json (DECISIONS.md D58).

Run once, before the extractor scores any model output. Afterwards `entities.load_frozen()` refuses a changed list.
Coverage on prompt slices is reported by `scripts/m4_entities.py`, which uses the frozen extractor.
"""

import datetime
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from ctirl.eval import entities  # noqa: E402


def main():
    names = entities.software_names(entities.BUNDLE)
    ex = entities.Extractor(names)
    if entities.MANIFEST.exists():
        print("manifest exists; not overwriting. Hash now:", ex.sha256())
        return
    manifest = {
        "version": entities.VERSION,
        "list_sha256": ex.sha256(),
        "types": [*entities.PATTERNS, "software_name"],
        "software_names": len(names),
        "software_names_source": "ATT&CK Enterprise v17.1 malware and tool names, "
        f">= {entities.MIN_NAME} characters, sha256 of the bundle "
        + hashlib.sha256(entities.BUNDLE.read_bytes()).hexdigest(),
        "frozen_on": datetime.date.today().isoformat(),
        "scored_model_output_before_freeze": False,
    }
    entities.MANIFEST.write_text(json.dumps(manifest, indent=1) + "\n")
    print(json.dumps(manifest, indent=1))


if __name__ == "__main__":
    main()
