"""A toy STIX bundle with the shapes the graph builder must handle."""


def technique(ident: str, tactics: list[str], **flags) -> dict:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{ident}",
        "external_references": [{"source_name": "mitre-attack", "external_id": ident}],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
        **flags,
    }


def subtechnique_of(child: str, parent: str) -> dict:
    return {
        "type": "relationship",
        "relationship_type": "subtechnique-of",
        "source_ref": f"attack-pattern--{child}",
        "target_ref": f"attack-pattern--{parent}",
    }


def other(kind: str, ident: str) -> dict:
    return {"type": kind, "id": f"{kind}--{ident}",
            "external_references": [{"source_name": "mitre-attack", "external_id": ident}]}


OBJECTS = [
    technique("T1059", ["execution"]),
    technique("T1059.001", ["execution"]),
    technique("T1059.003", []),  # no tactics of its own: inherits the parent's
    technique("T1053", ["execution", "persistence"]),
    technique("T1547", ["persistence"]),
    technique("T1562", ["defense-evasion"], revoked=True),
    technique("T1064", ["execution"], x_mitre_deprecated=True),
    subtechnique_of("T1059.001", "T1059"),
    subtechnique_of("T1059.003", "T1059"),
    other("x-mitre-tactic", "TA0002"),
    other("course-of-action", "M1038"),
]
