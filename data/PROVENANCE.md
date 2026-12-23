# Data and model provenance

## Models

| Model | Revision | License (model card) | Location | Fetched |
|---|---|---|---|---|
| `Qwen/Qwen3-4B` | `1cfa9a7208912126459214e8b04321603b3df60c` | apache-2.0 | `~/.cache/huggingface/hub` | 2026-12-20 |

Weight files (SHA-256 recomputed locally and equal to the Hub blob IDs):

| File | Bytes | SHA-256 |
|---|---|---|
| `model-00001-of-00003.safetensors` | 3957900840 | `328a91d3122359d5547f9d79521205bc0a46e1f79a792dfe650e99fc2d651223` |
| `model-00002-of-00003.safetensors` | 3987450520 | `6cd087b316306a68c562436b5492edbcf6e16c6dba3a1308279caa5a58e21ca5` |
| `model-00003-of-00003.safetensors` | 99630640 | `e4bf436957184f4eeb86a80e9db394503f1f56446b2e6b7edeac5b81470f4ca1` |

No model that was already on this machine is used: none matches the pinned checkpoint.

## Datasets and ontology snapshots

Downloads so far are listed at the end; datasets are pinned at M3 and M4.

## Software

Exact versions are locked in `uv.lock`.

### Downloaded 2026-12-21 for M2 checks (formally pinned at M4)

| Item | Source | SHA-256 |
|---|---|---|
| ATT&CK Enterprise 17.1, `data/raw/attack-17.1/enterprise-attack-17.1.json` | github.com/mitre-attack/attack-stix-data (raw, master) | `0d1c347a4d584cf7e11ef46556c33b7689341443bf86299188d46c307274323b` |
| ATT&CK Enterprise 19.2 (2026-08-05), `data/raw/attack-19.2/enterprise-attack-19.2.json` | github.com/mitre-attack/attack-stix-data (`enterprise-attack/`) | `dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4` |
| ATT&CK Enterprise 20.1 (2026-11-05), `data/raw/attack-20.1/enterprise-attack-20.1.json` | github.com/mitre-attack/attack-stix-data (`enterprise-attack/`) | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` |
| CWE 4.17 (2025-04-03), `data/raw/cwe-4.17/cwec_v4.17.xml.zip` | cwe.mitre.org/data/xml/cwec_v4.17.xml.zip | `3dbceca1e48d018fd655db28059f417e7efc19b8269ecef85d9a37f05f27faea` |
| MITRE ATT&CK Defense Evasion split crosswalk, `data/raw/crosswalk/de-split-crosswalk.json` (v18 to v19, file dated 2026-04-28) | github.com/mitre-attack/attack-website, `modules/resources/docs/subtechniques/de-split-crosswalk.json` at commit `919e46baf3040e3eceafee672d9d31481e07e04a` | `a7198a47c2115fcce18fbb8f94500eb4e22bbe895a0a9b0b720b3b4364cb396c` |
| MITRE ATT&CK release changelog v17.1-v18.0, `data/raw/changelogs/changelog-v17.1-v18.0.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v17.1-v18.0/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `e5170c50d38ace2ca30a0290382b1751b76dc4a14e22236916d8f5f747d1a51c` |
| MITRE ATT&CK release changelog v18.0-v18.1, `data/raw/changelogs/changelog-v18.0-v18.1.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v18.0-v18.1/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `199696750771099c5a32fa5d85d25a7273b482b20d7a6c55fb906817cd1971a5` |
| MITRE ATT&CK release changelog v18.1-v19.0, `data/raw/changelogs/changelog-v18.1-v19.0.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v18.1-v19.0/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `07a57879c411fc3d87be3cad574772b4baec5d9d4ddf6341553e4ffb4aff850e` |
| MITRE ATT&CK release changelog v19.0-v19.1, `data/raw/changelogs/changelog-v19.0-v19.1.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v19.0-v19.1/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `d79a6203a8b27626dfa6787c9a48f3a455bfe7509a433601da3b68799b1a6dbb` |
| MITRE ATT&CK release changelog v19.1-v19.2, `data/raw/changelogs/changelog-v19.1-v19.2.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v19.1-v19.2/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `d3ab33b4ea552d35da611c8226135fab5e5c2c5b10f5152b2d8ebb36371b3a1e` |
| MITRE ATT&CK release changelog v19.2-v20.0, `data/raw/changelogs/changelog-v19.2-v20.0.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v19.2-v20.0/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `baef241f5e08d1b6b8efa031e46d761207af66c99dd966e42f2e8b5b6c427dd0` |
| MITRE ATT&CK release changelog v20.0-v20.1, `data/raw/changelogs/changelog-v20.0-v20.1.json` (supporting evidence only, never used for scoring, D61) | github.com/mitre-attack/attack-website, `modules/resources/docs/changelogs/v20.0-v20.1/changelog.json` at commit `eb28977cadad5e55ff12796e2b06dca2d2e66f85` | `5f9bbb2047c3066f54dbc72a4bf93d791b0d532c007956917e66eea317ab80b2` |

### Benchmarks, downloaded and frozen 2026-12-21

`scripts/download_benchmarks.py` pins each source; per-file SHA-256 in `data/manifests/benchmarks.sha256`; check with `scripts/verify_frozen.py`. Files are read-only and not committed.

| Source | Commit | License |
|---|---|---|
| `AI4Sec/cti-bench` (Hugging Face) | `9237e1636ee3e168fbe5ebdcc1c571de0525e568` | CC BY-NC-SA 4.0 |
| `TIGER-Lab/MMLU-Pro` (Hugging Face) | `b189ec765aa7ed75c8acfea42df31fdae71f97be` | MIT |
| `meta-llama/PurpleLlama` (GitHub), five CybersecurityBenchmarks data files | `ecde23d7cf4b21946bdcaed73bb3a8c46c6798b9` | MIT |
| `CrowdStrike/CyberSOCEval_data` (GitHub) | `ce7daa5bc7da51559ca97476d2277be02631783e` | reports CC BY-ND 4.0, Hybrid Analysis data CC BY-SA 4.0 |

### NVD CVE cache, downloaded 2026-12-22

`scripts/download_nvd.py` pulls the NVD CVE API 2.0 (nvd.nist.gov, no API key) in pages of 2,000 into `data/raw/nvd/cves-<startIndex>.json.gz`. The cache holds 226 files with 451,587 CVE records in total and is not committed. It is a moving snapshot (page timestamps start 2026-12-22 12:19 UTC+1). Checksum: SHA-256 of the sorted per-file `sha256sum` listing = `031c485b350a64100d60a16b210c3f576c82318f869d7312f991a41790e0fbcb`.
