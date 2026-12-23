"""M4: are the sources cited by the temporal ATT&CK candidates dated, and how many are dated after the cutoff?

A cited source's date is read from the reference description ("Author. (2022, December 2). Title. Retrieved ...").
Nothing is drawn or frozen here (DECISIONS.md D54, D62).
"""

# ruff: noqa: E501
import collections
import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from m4_temporal import CUTOFF, candidates  # noqa: E402

MONTHS = {m: i for i, m in enumerate(
    "January February March April May June July August September October November December".split(), 1)}
DATE = re.compile(r"\((\d{4})(?:, ([A-Z][a-z]+)(?: (\d{1,2}))?)?\)")


def source_date(desc):
    """Earliest date a source could have been published: first day of the stated year/month/day, or None."""
    m = DATE.search(desc)
    if not m:
        return None
    y, mon, d = int(m.group(1)), m.group(2), m.group(3)
    return datetime.date(y, MONTHS.get(mon, 1), int(d) if d else 1)


def main():
    rows = candidates()
    cut = datetime.date.fromisoformat(CUTOFF)
    stat = collections.Counter()
    by_kind = collections.defaultdict(collections.Counter)
    years = collections.Counter()
    for v in rows:
        ds = [source_date(r) for r in v["refs"]]
        dated = [d for d in ds if d]
        if not ds:
            c = "no reference"
        elif not dated:
            c = "no cited source dated"
        elif len(dated) < len(ds):
            c = "some sources undated"
        else:
            c = "all sources dated"
        stat[c] += 1
        if dated:
            newest = max(dated)
            years[newest.year] += 1
            tag = "newest source on/after cutoff" if newest >= cut else "newest source before cutoff"
            if all(d >= cut for d in dated) and len(dated) == len(ds):
                tag = "all sources on/after cutoff"
            stat[tag] += 1
            by_kind[v["kind"]][tag] += 1
        else:
            stat["no dated source"] += 1
            by_kind[v["kind"]]["no dated source"] += 1
    print(f"candidates {len(rows)}; cutoff {CUTOFF}")
    for k, n in stat.most_common():
        print(f"  {k}: {n}")
    print("newest cited source, by year:", sorted(years.items()))
    for k, c in by_kind.items():
        print(k, dict(c))


if __name__ == "__main__":
    main()
