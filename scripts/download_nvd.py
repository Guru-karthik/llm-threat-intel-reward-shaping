"""Cache the raw NVD CVE records from the official API 2.0, one gzip file per page, resumable.

No key is needed; an optional key in NVD_API_KEY (never printed) allows more requests. Respects the published
limits: 5 requests per 30 s without a key, 50 with one.
"""

import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data/raw/nvd"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000


def fetch(start: int, key: str | None) -> bytes:
    headers = {"User-Agent": "ctirl"} | ({"apiKey": key} if key else {})
    for attempt in range(8):
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{API}?resultsPerPage={PAGE}&startIndex={start}",
                                                               headers=headers), timeout=180) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError) as error:  # 403/503 are common when the service is busy
            wait = 30 * (attempt + 1)
            print(f"retry {attempt + 1} at {start}: {type(error).__name__} {getattr(error, 'code', '')}, wait {wait}s",
                  flush=True)
            time.sleep(wait)
    raise RuntimeError(f"giving up at startIndex {start}")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    key = os.environ.get("NVD_API_KEY") or None
    pause = 0.8 if key else 6.5
    start, total = 0, None
    while total is None or start < total:
        path = OUT / f"cves-{start:07d}.json.gz"
        if path.exists():
            if total is None:
                total = json.loads(gzip.open(path).read())["totalResults"]
            start += PAGE
            continue
        raw = fetch(start, key)
        total = json.loads(raw)["totalResults"]
        partial = path.with_suffix(".partial")
        partial.write_bytes(gzip.compress(raw))
        partial.replace(path)
        print(f"page at {start} of {total}", flush=True)
        start += PAGE
        time.sleep(pause)
    print(f"done: {total} CVE records", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
