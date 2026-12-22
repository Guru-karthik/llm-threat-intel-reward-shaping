"""Compare ATT&CK Enterprise releases: counts per version and what became of each v17.1 technique ID."""

import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = {"17.1": "attack-17.1/enterprise-attack-17.1.json", "19.2": "attack-19.2/enterprise-attack-19.2.json",
         "20.1": "attack-20.1/enterprise-attack-20.1.json"}


def attack_id(obj: dict) -> str:
    return next(e["external_id"] for e in obj["external_references"] if e.get("source_name") == "mitre-attack")


def load(version: str) -> dict:
    objects = json.loads((ROOT / "data/raw" / FILES[version]).read_text())["objects"]
    by_id = {o["id"]: o for o in objects}
    techniques = {}
    for o in objects:
        if o["type"] == "attack-pattern":
            ext = next(e["external_id"] for e in o["external_references"] if e.get("source_name") == "mitre-attack")
            techniques[ext] = {"name": o["name"], "revoked": o.get("revoked", False),
                               "deprecated": o.get("x_mitre_deprecated", False),
                               "tactics": frozenset(p["phase_name"] for p in o.get("kill_chain_phases", [])),
                               "stix": o["id"], "sub": o.get("x_mitre_is_subtechnique", False)}
    replaced = {}
    for o in objects:
        if o["type"] == "relationship" and o["relationship_type"] == "revoked-by":
            old, new = by_id.get(o["source_ref"]), by_id.get(o["target_ref"])
            if old and new and old["type"] == new["type"] == "attack-pattern":
                replaced[attack_id(old)] = attack_id(new)
    return {"techniques": techniques, "replaced": replaced,
            "tactics": {o["x_mitre_shortname"] for o in objects if o["type"] == "x-mitre-tactic"}}


def main() -> None:
    data = {v: load(v) for v in FILES}
    print("| Version | Active techniques | Active sub-techniques | Revoked | Deprecated | Tactics "
          "| Techniques per tactic (min / max) |")
    print("|---|---|---|---|---|---|---|")
    for v, d in data.items():
        t = d["techniques"]
        active = {k: x for k, x in t.items() if not x["revoked"] and not x["deprecated"]}
        per = Counter(tac for x in active.values() for tac in x["tactics"])
        print(f"| {v} | {sum(not x['sub'] for x in active.values())} | {sum(x['sub'] for x in active.values())} | "
              f"{sum(x['revoked'] for x in t.values())} | "
              f"{sum(x['deprecated'] and not x['revoked'] for x in t.values())} | "
              f"{len(d['tactics'])} | {min(per.values())} / {max(per.values())} |")
    base = data["17.1"]["techniques"]
    old_active = {k: x for k, x in base.items() if not x["revoked"] and not x["deprecated"]}
    for target in ("19.2", "20.1"):
        new = data[target]["techniques"]
        outcome = Counter()
        examples: dict[str, list[str]] = {}
        for tid, x in old_active.items():
            n = new.get(tid)
            if n is None:
                status = "missing"
            elif n["revoked"]:
                status = "revoked and replaced" if tid in data[target]["replaced"] else "revoked"
            elif n["deprecated"]:
                status = "deprecated"
            elif n["name"] != x["name"] and n["tactics"] != x["tactics"]:
                status = "renamed and tactics changed"
            elif n["name"] != x["name"]:
                status = "renamed"
            elif n["tactics"] != x["tactics"]:
                status = "tactics changed"
            else:
                status = "unchanged"
            outcome[status] += 1
            examples.setdefault(status, []).append(tid)
        added = sum(1 for k, n in new.items() if k not in base and not n["revoked"] and not n["deprecated"])
        print(f"\nv17.1 active IDs ({len(old_active)}) in v{target}: {dict(outcome)}; "
              f"new active IDs not in v17.1: {added}")
        for status in ("revoked and replaced", "revoked", "deprecated", "missing"):
            if status in examples:
                print(f"  {status}: {len(examples[status])}, first: {examples[status][:6]}")


if __name__ == "__main__":
    main()
