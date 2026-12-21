# CWE reward (PROPOSED, waiting for approval; not implemented)

Source: CWE 4.17 (2025-04-03, inside the April 2025 training cutoff). Numbers: `scripts/cwe_stats.py`, output in `logs/cwe_stats.log`.

## Graph

- Nodes: the 943 non-deprecated weaknesses. Categories and views are never nodes.
- Edges: `ChildOf` from **view 1000 (Research Concepts) plus view 1003 (Simplified Mapping)**, all parents, not only `Primary`. Acyclic.
  - View 1000 alone reaches every weakness, but it puts intermediate levels NVD does not use: CWE-89's parent there is CWE-943 only.
  - View 1003 is what NVD labels with, but has 125 nodes, so most predictions could earn no partial credit (and it lacks CWE-269).
  - The union adds 24 edges to view 1000 and gives CWE-89 both 943 and 74 as parents.
- Several parents (138 nodes in view 1000): every direct parent counts. The highest matching tier wins.

## Tiers

| Prediction vs gold | C | B' | B'' |
|---|---|---|---|
| exact | 1.0 | 1.0 | 1.0 |
| direct parent | 0.5 | 0.0 | 0.5 |
| direct child | 0.4 | 0.0 | 0.5 |
| sibling (shares a direct parent) | 0.15 | 0.0 | 0.0 |
| shared category (below) | 0.05 | 0.0 | 0.0 |
| valid, unrelated | 0.0 | 0.0 | 0.0 |
| invalid (not in 4.17, deprecated, a category or view ID) or no prediction | -0.5 | -0.5 | -0.5 |

B'' is a Minerva-style shallow analogue: the paper must note that Minerva itself scores CWE sets with set-F1.

Gold labels must be active weaknesses, checked at dataset build. NVD also emits `NVD-CWE-noinfo`, `NVD-CWE-Other` and some category IDs; those records are dropped at build and counted.

## "Shared category": two options

| Option | Rule | Common golds where it can never fire | Unrelated random guess earns it |
|---|---|---|---|
| **A (literal)** | both in the same CWE-699 (Software Development) category | 12 of 27 (incl. CWE-20, 416, 352, 862) | 0.5% |
| **B (recommended)** | the two share an ancestor (or one is the other) within two `ChildOf` hops, ignoring the 10 Pillars | 1 of 27 | 2.2% |
| rejected | same Pillar | 0 of 27 | 26% |

"Common golds" is a hand-picked list of 27 frequently assigned CWEs, not a measurement on our data. That comes at M4.

B changes what the brief calls "shared category" into "near relative", which the paper has to say. A keeps the wording but the tier would be nearly inert.

## Examples (gold CWE-89, SQL injection)

| Prediction | Tier | C | B'' |
|---|---|---|---|
| CWE-943 or CWE-74 | parent | 0.5 | 0.5 |
| CWE-564 (Hibernate injection) | child | 0.4 | 0.5 |
| CWE-78, CWE-79 | sibling | 0.15 | 0.0 |
| CWE-707, CWE-20, CWE-787 | unrelated | 0.0 | 0.0 |

## Known weakness

Some gold CWEs hang directly under a Pillar (CWE-20 under 707, CWE-287 and 269 under 284). Their siblings then share only something very broad, yet earn 0.15. Siblings per node: median 7, maximum 53. The simple rule is proposed for consistency with ATT&CK; excluding Pillar parents from the sibling tier is the alternative.

## Decisions for you

1. View 1000 + 1003 union (recommended), or view 1000 only?
2. Shared category: A or B (recommended)?
3. Keep Pillar siblings at 0.15 (recommended), or score them 0.0?
