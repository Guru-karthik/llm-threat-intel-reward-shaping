"""M4 entity coverage check (CPU). Input-only entity extraction on a 100-prompt slice of each prompt source.

Reports the share of prompts with zero extractable observables under (a) the plan's list and (b) a proposed extended
list, and the entity types found. Taxonomy IDs (CWE, T-numbers) are never entities (empty-entity rule). Nothing is
frozen and no EPI threshold is set here (DECISIONS.md D54); the extended list awaits the owner's approval.
"""

# ruff: noqa: E501  (the extended patterns are long single-line regular expressions)
import random
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from m4_dedup import load_nvd, load_procedures  # noqa: E402

PLAN = {
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "hash": r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b",
    "registry_key": r"\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U|CC))\\[^\s,;]+",
    "event_id": r"\bEvent ?ID:? ?\d{3,5}\b",
}
EXTENDED = {
    "cve_id": r"\bCVE-\d{4}-\d{4,}\b",
    "url_or_domain": r"\bhttps?://[^\s,;)]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|gov|edu|ru|cn)\b",
    "file_name": r"\b[\w.-]+\.(?:exe|dll|sys|bat|ps1|vbs|js|sh|py|php|jsp|asp|aspx|cgi|conf|ini|xml|json|docx?|xlsx?|pdf|zip|lnk|so|cpl|scr|jar|plist|log|txt|dat|tmp)\b",
    "file_path": r"(?:\b[A-Za-z]:\\[^\s,;]+|(?<![\w/])/(?:etc|usr|var|bin|tmp|opt|proc|home|sys|dev)/[^\s,;]*|%\w+%\\?[^\s,;]*)",
    "api_or_function": r"\b(?:[A-Z][a-z]+){2,}(?:[AW])?\(\)?|\b\w+\(\)|\b(?:Create|Open|Write|Read|Virtual|Nt|Zw|Reg|Set|Get|Load)[A-Z]\w+\b",
    "port": r"\b[Pp]orts? \d{2,5}\b|\b(?:TCP|UDP)/\d{2,5}\b|\b(?:TCP|UDP) \d{2,5}\b",
    "product_version": r"\b[A-Z][\w+.-]*(?: [A-Z][\w+.-]*){0,3} (?:v)?\d+(?:\.\d+){1,3}\b",
    "protocol_or_service": r"\b(?:HTTPS?|DNS|SMB|RDP|SSH|FTP|SMTP|LDAP|Kerberos|NTLM|WMI|PowerShell|DCOM|SNMP|TLS|SSL|ICMP|RPC|WinRM|VNC|IMAP|POP3|Telnet)\b",
    "command_or_tool": r"\b(?:cmd|powershell|rundll32|regsvr32|mshta|wmic|schtasks|certutil|bitsadmin|msiexec|net|sc|reg|curl|wget|nc|netcat|ssh|scp|sudo|chmod|bash|python|perl)(?:\.exe)?\b(?= (?:-|/|\w+ ))",
    "software_or_malware_name": r"\b(?:[A-Z][a-z]*[A-Z]\w*|[A-Z]{2,}\d*)\b(?: RAT| Trojan| backdoor| malware| ransomware| loader| botnet)?",
}


def extract(text, patterns):
    return {k: re.findall(p, text) for k, p in patterns.items() if re.search(p, text)}


def report(name, texts):
    plan = [extract(t, PLAN) for t in texts]
    ext = [extract(t, {**PLAN, **EXTENDED}) for t in texts]
    strict = [{k: v for k, v in e.items() if k != "software_or_malware_name"} for e in ext]
    print(f"\n### {name} ({len(texts)} prompts)")
    print(
        f"Zero entities, plan list: {sum(not e for e in plan)}%; extended list: {sum(not e for e in ext)}%; "
        f"extended without the broad name pattern: {sum(not e for e in strict)}%"
    )
    c = Counter(k for e in ext for k in e)
    print("Prompts with at least one entity of a type: " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    for k in ("api_or_function", "software_or_malware_name", "product_version"):
        ex = [m if isinstance(m, str) else m[0] for e in ext for m in e.get(k, [])][:6]
        print(f"- examples, {k}: {ex}")


def main():
    nvd, proc = load_nvd(), load_procedures()
    rng = random.Random(42)
    report("NVD CVE descriptions", [i[1] for i in rng.sample(nvd, 100)])
    link = re.compile(r"\[([^\]]+)\]\([^)]*\)")  # keep a markdown link's label, drop its ATT&CK page address
    report("ATT&CK procedure examples", [link.sub(r"\1", p[1]) for p in rng.sample(proc, 100)])


if __name__ == "__main__":
    main()
