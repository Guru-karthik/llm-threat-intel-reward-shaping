"""M4 counts and feasibility (CPU only). Reads the local ATT&CK, CWE and NVD caches; writes nothing to data/.

Nothing here freezes a pool. It reports what is available so the owner can choose pool sizes (DECISIONS.md D54).
"""

import collections
import glob
import gzip
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ctirl.rewards.cwe import load_cwe_graph  # noqa: E402
from ctirl.rewards.graph import load_attack_graph  # noqa: E402

RAW = ROOT / "data/raw"
ATTACK = {
    "17.1": "attack-17.1/enterprise-attack-17.1.json",
    "19.2": "attack-19.2/enterprise-attack-19.2.json",
    "20.1": "attack-20.1/enterprise-attack-20.1.json",
}
CWE_ZIP = RAW / "cwe-4.17/cwec_v4.17.xml.zip"


def attack_section():
    print("## ATT&CK graphs (techniques and sub-techniques only)")
    graphs = {v: load_attack_graph(RAW / p) for v, p in ATTACK.items()}
    print(
        "| Version | Nodes | Techniques | Sub-techniques | Revoked | Deprecated | Active |\n"
        "|---|---|---|---|---|---|---|"
    )
    for v, g in graphs.items():
        n = g.number_of_nodes()
        sub = sum("." in x for x in g)
        rev = sum(d["revoked"] for _, d in g.nodes(data=True))
        dep = sum(d["x_mitre_deprecated"] for _, d in g.nodes(data=True))
        act = sum(not (d["revoked"] or d["x_mitre_deprecated"]) for _, d in g.nodes(data=True))
        print(f"| {v} | {n} | {n - sub} | {sub} | {rev} | {dep} | {act} |")
    g17 = graphs["17.1"]
    act17 = {n for n, d in g17.nodes(data=True) if not (d["revoked"] or d["x_mitre_deprecated"])}
    print("\nActive v17.1 techniques per tactic (a technique with several tactics counts once per tactic):")
    per = collections.Counter(t for n in act17 for t in g17.nodes[n]["tactics"])
    for t, c in sorted(per.items(), key=lambda x: -x[1]):
        print(f"- {t}: {c}")
    for v in ("19.2", "20.1"):
        g = graphs[v]
        same = changed = gone = 0
        for n in act17:
            if n not in g or g.nodes[n]["revoked"] or g.nodes[n]["x_mitre_deprecated"]:
                gone += 1
            elif g.nodes[n]["tactics"] != g17.nodes[n]["tactics"]:
                changed += 1
            else:
                same += 1
        act = {n for n, d in g.nodes(data=True) if not (d["revoked"] or d["x_mitre_deprecated"])}
        print(
            f"\nv17.1 active IDs ({len(act17)}) in v{v}: unchanged {same}, tactic set changed {changed}, "
            f"revoked/deprecated/missing {gone}; new IDs in v{v}: {len(act - act17)}"
        )
    return graphs


def procedures(graphs):
    """ATT&CK procedure examples: `uses` relationships whose target is a technique, with a description."""
    print("\n## ATT&CK procedure examples (prompt source b)")
    bundle = json.loads((RAW / ATTACK["17.1"]).read_text())["objects"]
    stix = {o["id"]: o for o in bundle}
    tid = {}
    for o in bundle:
        if o.get("type") == "attack-pattern":
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    tid[o["id"]] = r["external_id"]
    g17 = graphs["17.1"]
    rows = []
    for o in bundle:
        if (
            o.get("type") != "relationship"
            or o.get("relationship_type") != "uses"
            or o.get("revoked")
            or o.get("x_mitre_deprecated")
        ):
            continue
        if o["target_ref"] not in tid or not o.get("description"):
            continue
        t = tid[o["target_ref"]]
        if g17.nodes[t]["revoked"] or g17.nodes[t]["x_mitre_deprecated"]:
            continue
        text = re.sub(r"\(Citation: [^)]*\)", "", o["description"]).strip()
        src = stix.get(o["source_ref"], {}).get("type", "?")
        rows.append((t, text, src))
    print(f"Relationships with text and an active v17.1 technique: {len(rows)}")
    lens = sorted(len(r[1].split()) for r in rows)

    def q(p):
        return lens[int(p * (len(lens) - 1))]

    print(f"Words per text: p10 {q(0.1)}, median {q(0.5)}, p90 {q(0.9)}; under 10 words: {sum(x < 10 for x in lens)}")
    print("By source type:", dict(collections.Counter(r[2] for r in rows)))
    per_tech = collections.Counter(r[0] for r in rows)
    act17 = [n for n, d in g17.nodes(data=True) if not (d["revoked"] or d["x_mitre_deprecated"])]
    print(
        f"Techniques with at least one example: {len(per_tech)} of {len(act17)}; "
        f"with >=5: {sum(c >= 5 for c in per_tech.values())}; >=20: {sum(c >= 20 for c in per_tech.values())}; "
        f"max {max(per_tech.values())}"
    )
    top = sum(c for _, c in per_tech.most_common(10))
    print(f"Top 10 techniques hold {top / len(rows):.1%} of the examples")
    tac = collections.Counter(t for r in rows for t in g17.nodes[r[0]]["tactics"])
    print("Examples per tactic:", dict(tac.most_common()))
    distinct = len({r[1] for r in rows})
    print(f"Distinct texts: {distinct}")
    return rows


def nvd_section():
    print("\n## NVD CVEs labelled with a CWE (prompt source a)")
    cwe = load_cwe_graph(CWE_ZIP)
    total = 0
    items = []
    reasons = collections.Counter()
    for f in sorted(glob.glob(str(RAW / "nvd/*.json.gz"))):
        for v in json.load(gzip.open(f))["vulnerabilities"]:
            c = v["cve"]
            total += 1
            if c.get("vulnStatus") == "Rejected" or c["descriptions"][0]["value"].startswith("** REJECT"):
                reasons["rejected"] += 1
                continue
            en = [d["value"] for d in c["descriptions"] if d["lang"] == "en"]
            if not en:
                reasons["no English description"] += 1
                continue
            prim = {
                d["value"]
                for w in c.get("weaknesses", [])
                if w["source"] == "nvd@nist.gov" and w["type"] == "Primary"
                for d in w["description"]
            }
            if not prim:
                reasons["no NVD primary CWE"] += 1
                continue
            if len(prim) > 1:
                reasons["several primary CWEs"] += 1
                continue
            label = next(iter(prim))
            if not label.startswith("CWE-"):
                reasons[f"label {label}"] += 1
                continue
            if label not in cwe:
                reasons["CWE id not in CWE 4.17 graph"] += 1
                continue
            items.append({"id": c["id"], "text": en[0], "cwe": label, "published": c["published"][:10]})
    print(f"CVE records in the cache: {total}")
    for r, n in reasons.most_common():
        print(f"- excluded, {r}: {n}")
    print(f"Single primary CWE present in the CWE 4.17 graph: {len(items)}")
    words = sorted(len(i["text"].split()) for i in items)
    print(
        f"Words per description: p10 {words[len(words) // 10]}, median {words[len(words) // 2]}, "
        f"p90 {words[9 * len(words) // 10]}"
    )
    by_year = collections.Counter(i["published"][:4] for i in items)
    print("By publication year:", dict(sorted(by_year.items())))
    post = [i for i in items if i["published"] >= "2025-06-01"]
    print(f"Published on or after 2025-06-01 (temporal split candidates): {len(post)}")
    freq = collections.Counter(i["cwe"] for i in items)
    print(
        f"Distinct CWE labels: {len(freq)}; with >=5 items: {sum(c >= 5 for c in freq.values())}; "
        f">=20: {sum(c >= 20 for c in freq.values())}; >=100: {sum(c >= 100 for c in freq.values())}"
    )
    tot = len(items)
    top10 = freq.most_common(10)
    print(f"Top 10 labels hold {sum(c for _, c in top10) / tot:.1%}: " + ", ".join(f"{k} {c}" for k, c in top10))
    dup = len(items) - len({i["text"] for i in items})
    print(f"Exact duplicate descriptions: {dup}")
    return items, cwe


def main():
    graphs = attack_section()
    procedures(graphs)
    nvd_section()


if __name__ == "__main__":
    main()
