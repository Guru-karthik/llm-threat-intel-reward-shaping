"""M4 draft pools: a DRAFT allocation for review. Nothing is frozen or hashed (DECISIONS.md D54, D58).

Rules from the owner (2026-12-23): pools SFT 2,000 / raw GRPO 7,000 / validation 500 / sealed holdout 1,750;
about half the items from ATT&CK procedure examples and half from NVD CVEs, in every pool; at most 3% of a pool's
size per CWE (the same 3% cap is applied per technique as a proposal, not an instruction); procedure texts under
10 words are excluded; every dedup-flagged item and every procedure tied to a test software page is removed.
Pools are disjoint, drawn in a fixed order with seed 42 from items that predate the temporal cutoff (2025-06-01).
Output: counts to `logs/m4_pools.txt`, ids to `outputs/m4_draft/pools_draft.json` (git-ignored, redrawn at the freeze).
"""

# ruff: noqa: E501
import collections
import json
import random
import re
import sys
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from m4_counts import ATTACK, CWE_ZIP, RAW  # noqa: E402
from m4_dedup import CVE_RE, SW_RE, MinHash, bands, load_nvd, shingles, test_items  # noqa: E402

from ctirl.rewards.cwe import load_cwe_graph  # noqa: E402
from ctirl.rewards.graph import load_attack_graph  # noqa: E402

SEED, CUTOFF, CAP_SHARE, MIN_WORDS = 42, "2025-06-01", 0.03, 10
POOLS = [("holdout", 1750), ("validation", 500), ("sft", 2000), ("grpo", 7000)]  # drawn in this order
LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
OUT = ROOT / "outputs/m4_draft"
STAGE2B = OUT / "stage2b_flags.json"


def procedures():
    """Procedure examples from ATT&CK v17.1 with ids, cleaned text and the source object's ATT&CK ID."""
    bundle = json.loads((RAW / ATTACK["17.1"]).read_text())["objects"]
    ext, active = {}, set()
    for o in bundle:
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                ext[o["id"]] = r["external_id"]
        if o.get("type") == "attack-pattern" and not (o.get("revoked") or o.get("x_mitre_deprecated")):
            active.add(o["id"])
    rows = []
    for o in bundle:
        if (
            o.get("type") == "relationship"
            and o.get("relationship_type") == "uses"
            and o.get("description")
            and not (o.get("revoked") or o.get("x_mitre_deprecated"))
            and o["target_ref"] in active
        ):
            text = LINK.sub(r"\1", re.sub(r"\(Citation: [^)]*\)", "", o["description"]))
            rows.append(
                {
                    "id": o["id"],
                    "text": re.sub(r"\s+", " ", text).strip(),
                    "label": ext[o["target_ref"]],
                    "source": ext.get(o["source_ref"], "?"),
                    "created": o["created"][:10],
                }
            )
    return rows


def norm(text):
    return re.sub(r"\s+", " ", text.strip().lower())


def allocate(available, quota, cap):
    """Water-filling: shares proportional to availability, no label above `cap` or its availability."""
    alloc = {k: 0 for k in available}
    open_keys = {k for k, n in available.items() if n > 0}
    left = quota
    while left > 0 and open_keys:
        total = sum(available[k] - alloc[k] for k in open_keys)
        step = {
            k: min(cap - alloc[k], available[k] - alloc[k], (available[k] - alloc[k]) * left / total) for k in open_keys
        }
        whole = {k: int(v) for k, v in step.items()}
        if sum(whole.values()) == 0:  # hand out the remainder one by one, largest remaining share first
            for k in sorted(open_keys, key=lambda k: -(step[k] - whole[k]))[:left]:
                whole[k] = 1 if alloc[k] < min(cap, available[k]) else 0
            if sum(whole.values()) == 0:
                break
        for k, n in whole.items():
            alloc[k] += n
        left -= sum(whole.values())
        open_keys = {k for k in open_keys if alloc[k] < min(cap, available[k])}
    return alloc


def draw(rng, items, label_key, quota, cap):
    by = collections.defaultdict(list)
    for it in items:
        by[it[label_key]].append(it)
    alloc = allocate({k: len(v) for k, v in by.items()}, quota, cap)
    chosen = []
    for k in sorted(by):
        chosen += rng.sample(sorted(by[k], key=lambda i: i["id"]), alloc[k])
    return chosen


def flagged_nvd(nvd, tests):
    test_cves = {m.upper() for _, t, u in tests for m in CVE_RE.findall(t + " " + u)}
    ttext = {norm(t) for _, t, _ in tests}
    flagged = {
        i[0]
        for i in nvd
        if i[0].upper() in test_cves or norm(i[1]) in ttext or any(m.upper() in test_cves for m in CVE_RE.findall(i[1]))
    }
    mh, table, tsh = MinHash(), collections.defaultdict(list), []
    for k, (_, t, _) in enumerate(tests):
        tsh.append(shingles(t))
        for b in bands(mh.sig(tsh[k])):
            table[b].append(k)
    for cid, text, _ in nvd:
        sh = shingles(text)
        if any(
            len(sh & tsh[k]) / len(sh | tsh[k]) > 0.85 for k in {k for b in bands(mh.sig(sh)) for k in table.get(b, ())}
        ):
            flagged.add(cid)
    return flagged


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    out = []
    say = out.append
    tests = test_items()
    cwe = load_cwe_graph(CWE_ZIP)
    g17 = load_attack_graph(RAW / ATTACK["17.1"])
    roots = {n: sorted(a for a in nx.ancestors(cwe, n) | {n} if cwe.in_degree(a) == 0) for n in cwe}

    # NVD
    import glob
    import gzip

    published = {}
    for f in sorted(glob.glob(str(RAW / "nvd/*.json.gz"))):
        for v in json.load(gzip.open(f))["vulnerabilities"]:
            published[v["cve"]["id"]] = v["cve"]["published"][:10]
    nvd = [{"id": i, "text": t, "label": c, "published": published[i]} for i, t, c in load_nvd()]
    flags = flagged_nvd([(n["id"], n["text"], n["label"]) for n in nvd], tests)
    if STAGE2B.exists():
        flags |= set(json.loads(STAGE2B.read_text())["nvd"])
    seen, nvd_ok, dup = set(), [], 0
    for n in sorted(nvd, key=lambda n: n["id"]):
        if n["id"] in flags:
            continue
        if norm(n["text"]) in seen:
            dup += 1
            continue
        seen.add(norm(n["text"]))
        nvd_ok.append(n)
    pre = [n for n in nvd_ok if n["published"] < CUTOFF]
    say(
        f"NVD usable {len(nvd)}; dedup-flagged removed {len(flags)}; exact duplicate descriptions removed {dup}; "
        f"published on or after {CUTOFF} (kept for the temporal split) {len(nvd_ok) - len(pre)}; eligible for pools {len(pre)}"
    )

    # procedures
    proc = procedures()
    test_sw = {m for _, _, u in tests for m in SW_RE.findall(u)}
    short = [p for p in proc if len(p["text"].split()) < MIN_WORDS]
    leak = [p for p in proc if p["source"] in test_sw]
    both = [p for p in proc if p in short and p in leak]
    keep, seen = [], set()
    for p in sorted(proc, key=lambda p: p["id"]):
        if p in short or p in leak or norm(p["text"]) in seen:
            continue
        seen.add(norm(p["text"]))
        keep.append(p)
    say(
        f"Procedure examples {len(proc)}; under {MIN_WORDS} words (after removing citation markup and link addresses) "
        f"{len(short)}; tied to a test software page {len(leak)}; in both {len(both)}; "
        f"remaining after those and exact duplicates {len(keep)}"
    )
    for p in keep:
        p["tactics"] = sorted(g17.nodes[p["label"]]["tactics"])

    # draw
    rng = random.Random(SEED)
    pools, left_n, left_p = {}, pre, keep
    for name, size in POOLS:
        cap = int(CAP_SHARE * size)
        n_n = draw(rng, left_n, "label", size // 2, cap)
        p_n = draw(rng, left_p, "label", size - size // 2, cap)
        ids_n, ids_p = {i["id"] for i in n_n}, {i["id"] for i in p_n}
        left_n = [i for i in left_n if i["id"] not in ids_n]
        left_p = [i for i in left_p if i["id"] not in ids_p]
        pools[name] = {"nvd": n_n, "attack": p_n, "cap": cap}
    val = pools["validation"]
    rng2 = random.Random(SEED + 1)
    for part in ("nvd", "attack"):
        items = sorted(val[part], key=lambda i: (i["label"], i["id"]))
        rng2.shuffle(items)
        for k, it in enumerate(sorted(items, key=lambda i: i["label"])):
            it["dev"] = "Dev-Select" if k % 2 == 0 else "Dev-Accept"

    say("\n## Pools (draft)")
    for name, size in POOLS:
        p = pools[name]
        n_c = collections.Counter(i["label"] for i in p["nvd"])
        a_c = collections.Counter(i["label"] for i in p["attack"])
        say(
            f"\n### {name}: target {size}, drawn {len(p['nvd']) + len(p['attack'])} "
            f"(NVD {len(p['nvd'])}, ATT&CK {len(p['attack'])}); cap {p['cap']} per CWE / per technique"
        )
        say(
            f"- CWE labels used {len(n_c)}; largest {n_c.most_common(1)[0][0]} {n_c.most_common(1)[0][1]} "
            f"({n_c.most_common(1)[0][1] / size:.1%} of the pool); top 10 hold {sum(c for _, c in n_c.most_common(10)) / size:.1%}"
        )
        say(f"- techniques used {len(a_c)}; largest {a_c.most_common(1)[0][0]} {a_c.most_common(1)[0][1]}")
        tac = collections.Counter(t for i in p["attack"] for t in i["tactics"])
        say(
            "- ATT&CK items per tactic (multi-tactic techniques count once per tactic): "
            + ", ".join(f"{t} {c}" for t, c in tac.most_common())
        )
        br = collections.Counter(r for i in p["nvd"] for r in roots[i["label"]])
        say(
            "- NVD items per CWE root branch (an item counts once per root): "
            + ", ".join(f"{r} {c}" for r, c in br.most_common())
        )
        if name == "validation":
            d = collections.Counter(i["dev"] for part in ("nvd", "attack") for i in p[part])
            say(f"- Dev-Select {d['Dev-Select']}, Dev-Accept {d['Dev-Accept']}")
    all_t = collections.Counter(t for pl in pools.values() for i in pl["attack"] for t in i["tactics"])
    say("\n## Across all pools")
    say("ATT&CK items per tactic: " + ", ".join(f"{t} {c}" for t, c in all_t.most_common()))
    thin_t = [t for t in {t for g in g17 for t in g17.nodes[g]["tactics"]} if all_t[t] < 100]
    say(f"Tactics with fewer than 100 items across all pools: {sorted(thin_t)}")
    used_cwe = {i["label"] for pl in pools.values() for i in pl["nvd"]}
    used_tech = {i["label"] for pl in pools.values() for i in pl["attack"]}
    avail_cwe = {n["label"] for n in pre}
    say(
        f"CWE labels available {len(avail_cwe)}, used {len(used_cwe)}; techniques with an eligible example "
        f"{len({p['label'] for p in keep})}, used {len(used_tech)}"
    )
    inter = [set(i["id"] for part in ("nvd", "attack") for i in pools[n][part]) for n, _ in POOLS]
    say("Pairwise overlaps (must be 0): " + str(sum(len(a & b) for k, a in enumerate(inter) for b in inter[k + 1 :])))
    (OUT / "pools_draft.json").write_text(
        json.dumps(
            {n: {k: [i["id"] for i in v] for k, v in p.items() if k != "cap"} for n, p in pools.items()}, indent=1
        )
    )
    text = "\n".join(out)
    (ROOT / "logs/m4_pools.txt").write_text(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
