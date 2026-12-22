"""The B2 three-shot examples, read from docs/b2_exemplars.md (frozen; the file's SHA-256 is in DECISIONS.md)."""

import hashlib
import re
from pathlib import Path

PATH = Path(__file__).resolve().parents[3] / "docs/b2_exemplars.md"


def sha256(path: Path = PATH) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path: Path = PATH) -> list[dict]:
    """Chat turns: user, assistant, three times."""
    messages = []
    for section in re.split(r"^## Example \d+[^\n]*\n", path.read_text(), flags=re.M)[1:]:
        section = section.split("\n## ")[0]  # the last example is followed by a "## Limits" section
        match = re.fullmatch(r"\*\*User\*\*\n\n(.+?)\n\n\*\*Assistant\*\*\n\n(.+?)\s*", section, re.S)
        if match is None:
            raise ValueError("unreadable exemplar section")
        messages += [{"role": "user", "content": match.group(1).strip()},
                     {"role": "assistant", "content": match.group(2).strip()}]
    if len(messages) != 6:
        raise ValueError(f"expected three examples, found {len(messages) // 2}")
    return messages
