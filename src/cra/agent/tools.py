"""Tool schemas the model can call. Every tool is read-only."""

SEARCH_CONTROLS = {
    "name": "search_controls",
    "description": (
        "Search the indexed public standards (NIST SP 800-53 r5, PCI DSS v4, RBI IT Master "
        "Direction, Google Cloud security docs). Returns passages with chunk IDs to cite."
    ),
    "parameters": {
        "type": "object",
        "properties": {"query": {"type": "string", "description": "What to look for"}},
        "required": ["query"],
    },
}

AUDIT_GCP = {
    "name": "audit_gcp",
    "description": (
        "Run the deterministic misconfiguration rules over the attached GCP snapshot. "
        "Returns findings with rule IDs, resources and mapped control IDs."
    ),
    "parameters": {"type": "object", "properties": {}},
}

PROPOSE_FIX = {
    "name": "propose_fix",
    "description": "Draft a Terraform fix (text only, never applied) for one audit finding.",
    "parameters": {
        "type": "object",
        "properties": {
            "rule_id": {"type": "string"},
            "resource": {"type": "string"},
        },
        "required": ["rule_id", "resource"],
    },
}


def tool_schemas(with_snapshot: bool) -> list[dict]:
    return [SEARCH_CONTROLS, AUDIT_GCP, PROPOSE_FIX] if with_snapshot else [SEARCH_CONTROLS]
