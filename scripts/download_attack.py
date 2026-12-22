"""Download further ATT&CK Enterprise releases from the official versioned data repository (read-only files)."""

import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack"
VERSIONS = ["19.2", "20.1"]  # the last release of each major version after the pinned 17.1


def main() -> int:
    for version in VERSIONS:
        target = ROOT / f"data/raw/attack-{version}/enterprise-attack-{version}.json"
        if target.exists():
            print(f"{version}: already present")
            continue
        request = urllib.request.Request(f"{REPO}/enterprise-attack-{version}.json", headers={"User-Agent": "ctirl"})
        with urllib.request.urlopen(request, timeout=300) as response:
            data = response.read()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o444)
        print(f"{version}: {len(data)} bytes sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
