"""One-click fixes: GitHub `suggestion` blocks that edit the user's own .tf lines.

The draft fixes in cra.audit.fixes are whole resources to copy. Where a finding comes down to
one setting inside the flagged block (a CIDR, a flag, a nested block to drop), this module
works out the exact lines to replace and their new text, so a reviewer can commit the fix
from the pull request. Anything less certain gets no suggestion: a wrong one-click change is
worse than none, so each rule only fires when the block has the shape it expects.
"""

import re
from dataclasses import dataclass

from cra.audit.fixes import IAP_RANGE
from cra.audit.rules import Finding
from cra.audit.snapshot import Snapshot

PUBLIC = ("allUsers", "allAuthenticatedUsers")
_META = re.compile(r"^\s*(for_each|count)\s*=")


@dataclass
class Suggestion:
    start_line: int  # 1-based, inclusive, in the .tf file
    end_line: int
    replacement: list[str]  # empty: delete the lines
    explanation: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _code(line: str) -> str:
    """The line without its trailing comment (strings kept)."""
    out, in_str, i = [], False, 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                out.append(line[i : i + 2])
                i += 2
                continue
            in_str = ch != '"'
        elif ch == '"':
            in_str = True
        elif ch == "#" or line.startswith("//", i):
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _depth_delta(line: str) -> int:
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', _code(line))
    return code.count("{") - code.count("}")


def _end(lines: list[str], start: int) -> int:
    """Index of the line that closes the block opened at `start` (0-based)."""
    depth = 0
    for n in range(start, len(lines)):
        depth += _depth_delta(lines[n])
        if depth <= 0:
            return n
    return len(lines) - 1


def _children(lines: list[str], start: int, end: int) -> list[tuple[int, int, str]]:
    """Direct child items of the block start..end: (first, last, text of first line)."""
    out, n = [], start + 1
    while n < end:
        if not lines[n].strip() or lines[n].strip().startswith(("#", "//")):
            n += 1
            continue
        last = _end(lines, n) if _depth_delta(lines[n]) > 0 else n
        out.append((n, last, lines[n]))
        n = last + 1
    return out


def _attr(lines, start, end, name) -> int | None:
    pat = re.compile(rf"^\s*{re.escape(name)}\s*=")
    for first, last, text in _children(lines, start, end):
        if first == last and pat.match(text):
            return first
    return None


def _block(lines, start, end, name) -> tuple[int, int] | None:
    pat = re.compile(rf"^\s*{re.escape(name)}\s*\{{")
    for first, last, text in _children(lines, start, end):
        if pat.match(text):
            return first, last
    return None


def _set_value(line: str, value: str) -> str:
    head, _, _ = line.partition("=")
    return f"{head}= {value}"


def _single(n: int, line: str, explanation: str) -> Suggestion:
    return Suggestion(n + 1, n + 1, [line], explanation)


def _firewall(f: Finding, lines, s, e, snapshot: Snapshot) -> Suggestion | None:
    rule = next((r for r in snapshot.firewall_rules if r.name == f.resource), None)
    if rule is None:
        return None
    # Narrowing the source to IAP only fits a rule that exists for SSH/RDP; a rule that also
    # serves other ports would lose that traffic, so it gets the drafted fix instead.
    for a in rule.allowed:
        if a.protocol.lower() not in {"tcp", "6"} or not a.ports:
            return None
        if any(p not in {"22", "3389"} for p in a.ports):
            return None
    n = _attr(lines, s, e, "source_ranges")
    if n is None or not re.search(r'"(0\.0\.0\.0/0|::/0)"', lines[n]) or "]" not in lines[n]:
        return None
    return _single(
        n,
        _set_value(lines[n], f'["{IAP_RANGE}"] # Identity-Aware Proxy TCP forwarding'),
        "Only Identity-Aware Proxy can reach these ports; connect with `gcloud compute ssh "
        "--tunnel-through-iap` (or an IAP tunnel for RDP).",
    )


def _bool(name: str, value: str, why: str, nested: tuple[str, ...] = ()):
    def make(f: Finding, lines, s, e, snapshot) -> Suggestion | None:
        for block in nested:
            found = _block(lines, s, e, block)
            if found is None:
                return None
            s, e = found
        n = _attr(lines, s, e, name)
        if n is None:
            return None
        return _single(n, _set_value(lines[n], value), why)

    return make


def _ubla(f: Finding, lines, s, e, snapshot) -> Suggestion | None:
    n = _attr(lines, s, e, "uniform_bucket_level_access")
    why = "Only IAM decides access to the bucket; move any object ACL grants to IAM first."
    if n is not None:
        return _single(n, _set_value(lines[n], "true"), why)
    kids = _children(lines, s, e)
    indent = re.match(r"^\s*", kids[0][2]).group(0) if kids else "  "
    # A blank line after it keeps terraform fmt from realigning the attributes below.
    new = [lines[s], f"{indent}uniform_bucket_level_access = true"] + ([""] if kids else [])
    return Suggestion(s + 1, s + 1, new, why)


def _public_member(f: Finding, lines, s, e, snapshot) -> Suggestion | None:
    header = lines[s]
    if 'resource "google_storage_bucket_iam_member"' not in header:
        return None
    body = lines[s : e + 1]
    if any(_META.match(line) for line in body):
        return None
    member = _attr(lines, s, e, "member")
    if member is None or not any(f'"{p}"' in lines[member] for p in PUBLIC):
        return None
    return Suggestion(
        s + 1,
        e + 1,
        [],
        "Remove the public grant; share objects with signed URLs or named groups instead.",
    )


def _no_external_ip(f: Finding, lines, s, e, snapshot) -> Suggestion | None:
    nics = [c for c in _children(lines, s, e) if re.match(r"^\s*network_interface\s*\{", c[2])]
    if len(nics) != 1:
        return None
    found = _block(lines, nics[0][0], nics[0][1], "access_config")
    if found is None:
        return None
    first, last = found
    return Suggestion(
        first + 1,
        last + 1,
        [],
        "No external IP: reach the VM through IAP and send egress through Cloud NAT.",
    )


def _set_or_add(name: str, value: str, why: str):
    """Set `name = value` in the block, or add it as the block's first argument."""

    def make(f: Finding, lines, s, e, snapshot) -> Suggestion | None:
        if any(_META.match(line) for line in lines[s : e + 1]):
            return None
        n = _attr(lines, s, e, name)
        if n is not None:
            return _single(n, _set_value(lines[n], value), why)
        kids = _children(lines, s, e)
        indent = re.match(r"^\s*", kids[0][2]).group(0) if kids else "  "
        new = [lines[s], f"{indent}{name} = {value}"] + ([""] if kids else [])
        return Suggestion(s + 1, s + 1, new, why)

    return make


SUGGESTERS = {
    "GCP-FW-001": _firewall,
    "GCP-FW-002": _firewall,
    "GCP-GCS-001": _public_member,
    "GCP-GCS-002": _ubla,
    "GCP-VM-004": _bool(
        "can_ip_forward", "false", "Turn off IP forwarding unless this VM routes traffic."
    ),
    "GCP-VM-005": _bool(
        "enable_secure_boot",
        "true",
        "Turn on Shielded VM secure boot.",
        nested=("shielded_instance_config",),
    ),
    "GCP-VM-006": _no_external_ip,
    "GCP-KMS-001": _set_or_add(
        "rotation_period", '"7776000s"', "Rotate the key automatically every 90 days."
    ),
    "GCP-GKE-002": _set_or_add("enable_shielded_nodes", "true", "Turn on Shielded GKE nodes."),
    "GCP-SQL-004": _bool(
        "enabled",
        "true",
        "Turn on automated backups.",
        nested=("settings", "backup_configuration"),
    ),
}


def suggest(
    finding: Finding, lines: list[str], start_line: int, snapshot: Snapshot
) -> Suggestion | None:
    """A suggestion for the resource block that starts at `start_line` (1-based)."""
    make = SUGGESTERS.get(finding.rule_id)
    if make is None or not 0 < start_line <= len(lines):
        return None
    s = start_line - 1
    return make(finding, lines, s, _end(lines, s), snapshot)
