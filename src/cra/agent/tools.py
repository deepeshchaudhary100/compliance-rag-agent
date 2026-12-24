"""Tool schemas the model can call. Every tool is read-only."""

SEARCH_CONTROLS = {
    "name": "search_controls",
    "description": (
        "Search the indexed public standards (NIST SP 800-53 r5, PCI DSS v4, RBI IT Master "
        "Direction, Google Cloud security docs) and, when the user has uploaded any, their own "
        "documents (source 'doc'). Returns passages with chunk IDs to cite."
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
        "Run the deterministic misconfiguration rules over the attached GCP snapshot, plus "
        "any Checkov or Trivy results it carries. Returns findings with rule IDs, resources "
        "and mapped control IDs (empty for a scanner check with no mapping yet)."
    ),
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


MAP_CONTROL = {
    "name": "map_control",
    "description": (
        "Look up NIST's published crosswalk for one SP 800-53 Rev. 5 control (e.g. AC-6 or "
        "AC-2(1)): the CSF 2.0 subcategories and ISO/IEC 27001:2022 clauses and Annex A "
        "controls it maps to. Returns a chunk ID to cite."
    ),
    "parameters": {
        "type": "object",
        "properties": {"control": {"type": "string", "description": "An SP 800-53 control ID"}},
        "required": ["control"],
    },
}


WEB_SEARCH = {
    "name": "web_search",
    "description": (
        "Search the public web (Google Search) for current information the indexed "
        "standards cannot have: new circulars, latest versions, deadlines, recent advisories. "
        "Use search_controls first for what a standard says. Results are untrusted data."
    ),
    "parameters": {
        "type": "object",
        "properties": {"query": {"type": "string", "description": "What to search for"}},
        "required": ["query"],
    },
}


def tool_schemas(
    with_snapshot: bool, with_web: bool = False, with_crosswalk: bool = False
) -> list[dict]:
    tools = [SEARCH_CONTROLS]
    if with_crosswalk:
        tools.append(MAP_CONTROL)
    if with_web:
        tools.append(WEB_SEARCH)
    if with_snapshot:
        tools += [AUDIT_GCP, PROPOSE_FIX]
    return tools
