"""Hierarchy facts from the pinned CWE release, backing docs/cwe_reward_proposal.md.

Read-only analysis. Defines no reward.
"""

import argparse
import statistics
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

NS = "{http://cwe.mitre.org/cwe-7}"
# CWE Top 25 style entries that NVD assigns often; a spot check of coverage, not a data statistic.
COMMON = [79, 89, 787, 125, 20, 22, 78, 416, 352, 434, 862, 476, 287, 190, 502, 77, 119, 798, 918, 306, 362, 269, 94,
          863, 276, 200, 400]


def members(root: ET.Element, tag: str, ident: str) -> list[int]:
    node = root.find(f"{NS}{'Categories' if tag == 'Category' else 'Views'}/{NS}{tag}[@ID='{ident}']")
    block = node.find(f"{NS}Relationships") if tag == "Category" else node.find(f"{NS}Members")
    return [] if block is None else [int(m.get("CWE_ID")) for m in block.findall(f"{NS}Has_Member")]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--zip", type=Path, default=Path("data/raw/cwe-4.17/cwec_v4.17.xml.zip"))
    args = p.parse_args()
    with zipfile.ZipFile(args.zip) as z:
        root = ET.fromstring(z.read(z.namelist()[0]))
    print("release", root.get("Version"), root.get("Date"))

    weaknesses = {int(w.get("ID")): w for w in root.iter(f"{NS}Weakness") if w.get("Abstraction")}
    active = {i for i, w in weaknesses.items() if w.get("Status") not in ("Deprecated", "Obsolete")}
    print("weaknesses", len(weaknesses), dict(Counter(w.get("Status") for w in weaknesses.values())))

    for view in ("1000", "1003"):
        parents, primary = defaultdict(set), defaultdict(set)
        for i in active:
            for r in weaknesses[i].iter(f"{NS}Related_Weakness"):
                parent = int(r.get("CWE_ID"))
                if r.get("Nature") == "ChildOf" and r.get("View_ID") == view and parent in active:
                    parents[i].add(parent)
                    if r.get("Ordinal") == "Primary":
                        primary[i].add(parent)
        nodes = set(parents) | {x for s in parents.values() for x in s}
        children = defaultdict(set)
        for child, ps in parents.items():
            for parent in ps:
                children[parent].add(child)
        siblings = {i: len({c for q in parents[i] for c in children[q]} - {i}) for i in parents}
        print(f"\nview {view}: nodes {len(nodes)}, edges {sum(map(len, parents.values()))}, "
              f"with >1 parent {sum(len(s) > 1 for s in parents.values())}, "
              f"parents-per-node {dict(sorted(Counter(map(len, parents.values())).items()))}")
        print(f"  nodes with a parent but no Primary one {sum(1 for i in parents if not primary[i])}")
        print(f"  siblings per node: median {statistics.median(siblings.values())}, max {max(siblings.values())}")
        print(f"  common-CWE coverage {sum(c in nodes for c in COMMON)}/{len(COMMON)}; "
              f"missing {[c for c in COMMON if c not in nodes]}")

    cats = {c: set(members(root, "Category", str(c))) & active for c in members(root, "View", "699")}
    covered = set().union(*cats.values())
    sizes = [len(s) for s in cats.values()]
    print(f"\nview 699: categories {len(cats)}, weaknesses covered {len(covered)}/{len(active)}, "
          f"size median {statistics.median(sizes)}, max {max(sizes)}")
    print(f"  common-CWE coverage {sum(c in covered for c in COMMON)}/{len(COMMON)}; "
          f"missing {[c for c in COMMON if c not in covered]}")

    tier_comparison(root, weaknesses, active, cats)


def tier_comparison(root: ET.Element, weaknesses: dict, active: set[int], cats: dict[int, set[int]]) -> None:
    """For each candidate 'shared category' rule: how often an unrelated random guess would earn the 0.05."""

    def edges(views: tuple[str, ...]) -> dict[int, set[int]]:
        return {
            i: {int(r.get("CWE_ID")) for r in weaknesses[i].iter(f"{NS}Related_Weakness")
                if r.get("Nature") == "ChildOf" and r.get("View_ID") in views and int(r.get("CWE_ID")) in active}
            for i in active
        }

    pillars = {i for i in active if weaknesses[i].get("Abstraction") == "Pillar"}
    for label, views in (("view 1000", ("1000",)), ("view 1000+1003", ("1000", "1003"))):
        parents = edges(views)

        def up(i: int, hops: int) -> set[int]:
            seen, frontier = set(), {i}
            for _ in range(hops):
                frontier = {p for n in frontier for p in parents[n]}
                seen |= frontier
            return seen

        rules = {
            "699 category": {i: {c for c, m in cats.items() if i in m} for i in active},
            "ancestor <=2 hops, no pillars": {i: (up(i, 2) | {i}) - pillars for i in active},
            "same pillar": {i: (up(i, 20) | {i}) & pillars for i in active},
        }
        print(f"\nedges from {label}: {sum(map(len, parents.values()))}")
        for name, key in rules.items():
            hit = total = dead = 0
            for gold in COMMON:
                related = parents[gold] | {i for i in active if gold in parents[i]}
                related |= {i for i in active if parents[i] & parents[gold]}
                others = active - related - {gold}
                n = sum(bool(key[gold] & key[o]) for o in others)
                hit, total, dead = hit + n, total + len(others), dead + (n == 0)
            print(f"  {name:<32} random unrelated guess scores {hit / total:6.1%}; "
                  f"common golds where the tier can never fire: {dead}/{len(COMMON)}")
        print(f"  CWE-89 parents {sorted(parents[89])}; CWE-787 {sorted(parents[787])}; CWE-79 {sorted(parents[79])}")


if __name__ == "__main__":
    main()
