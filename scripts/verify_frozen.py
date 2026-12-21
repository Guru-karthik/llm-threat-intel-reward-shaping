"""Check every frozen file against its SHA-256 manifest. Exits non-zero on any difference."""

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(manifest: Path, root: Path = ROOT) -> list[str]:
    problems, listed = [], set()
    for line in manifest.read_text().splitlines():
        digest, relative = line.split("  ", 1)
        path = root / relative
        listed.add(path)
        if not path.is_file():
            problems.append(f"missing: {relative}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            problems.append(f"changed: {relative}")
        elif path.stat().st_mode & 0o222:
            problems.append(f"writable: {relative}")
    # A file added beside frozen ones is as much a change as an edited one.
    top = {root.joinpath(*p.relative_to(root).parts[:3]) for p in listed}
    for directory in sorted(d for d in top if d.is_dir()):
        extra = (p for p in directory.rglob("*") if p.is_file() and p not in listed)
        problems += [f"unlisted: {p.relative_to(root)}" for p in extra]
    return problems


def main() -> int:
    manifests = sorted((ROOT / "data/manifests").glob("*.sha256"))
    if not manifests:
        print("FAIL: no manifests found")
        return 1
    failed = False
    for manifest in manifests:
        problems = verify(manifest)
        print(f"{manifest.name}: {'OK' if not problems else 'FAIL'}")
        for problem in problems[:20]:
            print("  " + problem)
        failed |= bool(problems)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
