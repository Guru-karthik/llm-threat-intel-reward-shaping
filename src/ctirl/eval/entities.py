"""Input-only entity extraction for the evidence index (EPI), the extended list approved by the owner (DECISIONS.md D58).

The list is fixed here and hashed (`list_sha256`); `data/manifests/entity_list.json` records the hash and it must
match before the extractor scores any model output. Taxonomy IDs (CWE-n, T-numbers) are never entities, and
the extractor looks only at the prompt text. Nothing here was tuned on model output or on a test set.

Types: the plan's four (ipv4, hash, registry_key, event_id) plus cve_id, url_or_domain, file_name, file_path,
api_or_function, port, product_version, protocol_or_service, command_or_tool and software_name (names of
ATT&CK v17.1 software, matched exactly, five characters or more).
"""

# ruff: noqa: E501  (long single-line regular expressions)
import hashlib
import json
import re
from pathlib import Path

VERSION = 1
PATTERNS = {
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "hash": r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b",
    "registry_key": r"\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U|CC))\\[^\s,;]+",
    "event_id": r"\bEvent ?ID:? ?\d{3,5}\b",
    "cve_id": r"\bCVE-\d{4}-\d{4,}\b",
    "url_or_domain": r"\bhttps?://[^\s,;)]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|gov|edu|ru|cn)\b",
    "file_name": r"\b[\w.-]+\.(?:exe|dll|sys|bat|ps1|vbs|js|sh|py|php|jsp|asp|aspx|cgi|conf|ini|xml|json|docx?|xlsx?|pdf|zip|lnk|so|cpl|scr|jar|plist|log|txt|dat|tmp)\b",
    "file_path": r"(?:\b[A-Za-z]:\\[^\s,;]+|(?<![\w/])/(?:etc|usr|var|bin|tmp|opt|proc|home|sys|dev)/[^\s,;]*|%\w+%\\?[^\s,;]*)",
    "api_or_function": r"\b(?:[A-Z][a-z]+){2,}(?:[AW])?\(\)?|\b\w+\(\)|\b(?:Create|Open|Write|Read|Virtual|Nt|Zw|Reg|Set|Get|Load)[A-Z]\w+\b",
    "port": r"\b[Pp]orts? \d{2,5}\b|\b(?:TCP|UDP)/\d{2,5}\b|\b(?:TCP|UDP) \d{2,5}\b",
    "product_version": r"\b[A-Z][\w+.-]*(?: [A-Z][\w+.-]*){0,3} (?:v)?\d+(?:\.\d+){1,3}\b",
    "protocol_or_service": r"\b(?:HTTPS?|DNS|SMB|RDP|SSH|FTP|SMTP|LDAP|Kerberos|NTLM|WMI|PowerShell|DCOM|SNMP|TLS|SSL|ICMP|RPC|WinRM|VNC|IMAP|POP3|Telnet)\b",
    "command_or_tool": r"\b(?:cmd|powershell|rundll32|regsvr32|mshta|wmic|schtasks|certutil|bitsadmin|msiexec|net|sc|reg|curl|wget|nc|netcat|ssh|scp|sudo|chmod|bash|python|perl)(?:\.exe)?\b(?= (?:-|/|\w+ ))",
}
MIN_NAME = 5
_COMPILED = {k: re.compile(p) for k, p in PATTERNS.items()}


def software_names(bundle_path: Path) -> list[str]:
    """Names of ATT&CK software (malware and tools) in a STIX bundle, five characters or more, sorted."""
    objects = json.loads(Path(bundle_path).read_text())["objects"]
    names = {
        o["name"]
        for o in objects
        if o.get("type") in ("malware", "tool")
        and not o.get("revoked")
        and not o.get("x_mitre_deprecated")
        and len(o.get("name", "")) >= MIN_NAME
    }
    return sorted(names)


def list_sha256(names: list[str]) -> str:
    """SHA-256 of the patterns, the version and the sorted software names (the frozen entity list)."""
    blob = json.dumps({"version": VERSION, "patterns": PATTERNS, "software_names": sorted(names)}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


class Extractor:
    def __init__(self, names: list[str]):
        self.names = sorted(names)
        alt = "|".join(re.escape(n) for n in sorted(self.names, key=len, reverse=True))
        self._software = re.compile(rf"(?<![\w-])(?:{alt})(?![\w-])") if alt else None

    def sha256(self) -> str:
        return list_sha256(self.names)

    def extract(self, text: str) -> dict[str, list[str]]:
        """Entities by type in `text`; empty types are left out. Input-only: pass the prompt, never the output."""
        found = {}
        for kind, pattern in _COMPILED.items():
            hits = [m if isinstance(m, str) else m[0] for m in pattern.findall(text)]
            if hits:
                found[kind] = hits
        if self._software:
            hits = self._software.findall(text)
            if hits:
                found["software_name"] = hits
        return found

    def count(self, text: str) -> int:
        return sum(len(v) for v in self.extract(text).values())


ROOT = Path(__file__).resolve().parents[3]
BUNDLE = ROOT / "data/raw/attack-17.1/enterprise-attack-17.1.json"
MANIFEST = ROOT / "data/manifests/entity_list.json"


def load_frozen() -> Extractor:
    """The extractor, checked against the committed manifest; a mismatch means the list changed after the freeze."""
    extractor = Extractor(software_names(BUNDLE))
    frozen = json.loads(MANIFEST.read_text())["list_sha256"]
    if extractor.sha256() != frozen:
        raise RuntimeError(f"entity list differs from the frozen manifest: {extractor.sha256()} != {frozen}")
    return extractor
