"""Find shadowed, redundant, overly broad, risky and unused rules."""
from __future__ import annotations

from collections import Counter, defaultdict

from .model import Rule
from .readers import RuleSet

# Services that should not be reachable from the whole internet.
SENSITIVE_PORTS = {
    22: ("SSH", "admin"), 23: ("Telnet", "admin"), 3389: ("RDP", "admin"), 5900: ("VNC", "admin"),
    2375: ("Docker API (no TLS)", "admin"), 10250: ("Kubelet API", "admin"), 5985: ("WinRM", "admin"),
    21: ("FTP", "file"), 445: ("SMB", "file"), 139: ("NetBIOS", "file"), 2049: ("NFS", "file"),
    3306: ("MySQL", "database"), 5432: ("PostgreSQL", "database"), 1433: ("SQL Server", "database"),
    1521: ("Oracle", "database"), 27017: ("MongoDB", "database"), 6379: ("Redis", "database"),
    9200: ("Elasticsearch", "database"), 11211: ("Memcached", "database"), 5601: ("Kibana", "admin"),
    161: ("SNMP", "admin"),
}
PORT_PROTOCOLS = {161: {"udp"}, 11211: {"tcp", "udp"}, 2049: {"tcp", "udp"}}  # default: tcp

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
WEIGHTS = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
BROAD_PORT_COUNT = 1000


def _finding(rule: Rule, kind: str, severity: str, detail: str, fix: str, related: Rule | None = None) -> dict:
    return {
        "group": rule.group, "rule": rule.id, "name": rule.name, "kind": kind, "severity": severity,
        "detail": detail, "fix": fix, "related": related.id if related else "",
        "rule_text": rule.describe(), "line": rule.source_line,
    }


def _coverage(ruleset: RuleSet) -> tuple[list[dict], set[tuple[str, str]]]:
    """Shadowed, redundant and duplicate rules. Returns findings and the
    (group, id) of rules that can never take effect."""
    findings, dead = [], set()
    groups: dict[str, list[Rule]] = defaultdict(list)
    for r in ruleset.rules:
        if r.enabled:
            groups[r.group].append(r)
    for rules in groups.values():
        rules.sort(key=lambda r: r.order)
        for j, later in enumerate(rules):
            if ruleset.ordered:
                candidates = rules[:j]
            else:  # unordered: any other rule; for identical pairs flag only the later one
                candidates = [r for k, r in enumerate(rules) if k != j and (k < j or not r.same_match(later))]
            cover = next((r for r in candidates if r.covers(later)), None)
            if cover is None:
                continue
            if cover.action != later.action and ruleset.ordered:
                dead.add((later.group, later.id))
                if later.action == "deny":
                    findings.append(_finding(
                        later, "shadowed", "high",
                        f"Never applies: earlier rule {cover.id} ({cover.describe()}) allows all of this traffic first, "
                        "so the block you meant to apply does not happen.",
                        f"Move {later.id} above {cover.id}, or narrow {cover.id}.", cover))
                else:
                    findings.append(_finding(
                        later, "shadowed", "medium",
                        f"Never applies: earlier rule {cover.id} ({cover.describe()}) blocks all of this traffic first.",
                        f"Remove {later.id}, or move it above {cover.id} if the access is still needed.", cover))
            elif later.same_match(cover):
                dead.add((later.group, later.id))
                findings.append(_finding(later, "duplicate", "low", f"Same match and action as rule {cover.id}.",
                                         f"Delete {later.id}.", cover))
            elif cover.action == later.action:
                dead.add((later.group, later.id))
                findings.append(_finding(later, "redundant", "low",
                                         f"Fully covered by rule {cover.id} ({cover.describe()}).",
                                         f"Delete {later.id}, or narrow {cover.id} if {later.id} is the intended scope.",
                                         cover))
    return findings, dead


def _exposure(rule: Rule) -> list[dict]:
    out = []
    if not (rule.enabled and rule.action == "allow" and rule.direction == "in" and rule.src.is_internet()):
        return out
    from_any = rule.src.is_any
    who = "the whole internet" if from_any else f"public addresses {rule.src}"
    if rule.protocol == "any" and rule.ports.is_any and rule.dst.is_any and from_any:
        out.append(_finding(rule, "allow_any_any", "critical",
                            "Allows every protocol and port from anywhere to anywhere.",
                            "Replace with rules for the specific services and sources that need access."))
        return out
    if rule.ports.count() >= BROAD_PORT_COUNT and rule.protocol != "icmp":
        out.append(_finding(rule, "broad_ports", "high" if from_any else "medium",
                            f"Opens {rule.ports.count():,} ports ({rule.ports}) to {who}.",
                            "List only the ports the service listens on."))
    hits = []
    for port, (svc, kind) in SENSITIVE_PORTS.items():
        proto_ok = rule.protocol == "any" or rule.protocol in PORT_PROTOCOLS.get(port, {"tcp"})
        if proto_ok and rule.ports.contains(port):
            hits.append(f"{svc} ({port})")
    if len(hits) > 4:
        hits = hits[:4] + [f"{len(hits) - 4} more sensitive services"]
    if hits:
        sev = "critical" if from_any else "medium"
        out.append(_finding(rule, "exposed_service", sev,
                            f"{', '.join(hits)} reachable from {who}.",
                            "Restrict the source to a VPN, bastion or office range, or put the service behind a "
                            "private endpoint."))
    return out


def analyze(ruleset: RuleSet) -> dict:
    findings, dead = _coverage(ruleset)
    for r in ruleset.rules:
        if (r.group, r.id) not in dead:
            findings.extend(_exposure(r))
        if r.enabled and r.direction == "out" and r.action == "allow" and r.dst.is_any \
                and r.ports.is_any and r.protocol == "any":
            findings.append(_finding(r, "open_egress", "low", "Allows all outbound traffic to anywhere.",
                                     "Limit egress to the destinations and ports workloads need."))
        if r.enabled and r.hits == 0 and (r.group, r.id) not in dead:
            findings.append(_finding(r, "unused", "low", "Hit count is 0 for the export period.",
                                     "Confirm with the owner, then disable and later delete it."))
        if not r.enabled:
            findings.append(_finding(r, "disabled", "info", "Rule is disabled.",
                                     "Delete it if it is no longer needed."))
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["group"], _order_of(ruleset, f)))
    counts = Counter(f["severity"] for f in findings)
    score = max(0, 100 - sum(WEIGHTS[s] * n for s, n in counts.items()))
    kinds = Counter(f["kind"] for f in findings)
    return {
        "source": ruleset.source,
        "ordered": ruleset.ordered,
        "rules": len(ruleset.rules),
        "groups": len({r.group for r in ruleset.rules}),
        "score": score,
        "by_severity": {s: counts.get(s, 0) for s in SEVERITY_ORDER},
        "by_kind": dict(sorted(kinds.items())),
        "cleanup_candidates": len(dead) + kinds.get("unused", 0) + kinds.get("disabled", 0),
        "findings": findings,
        "issues": ruleset.issues,
        "notes": ruleset.notes,
    }


def _order_of(ruleset: RuleSet, f: dict) -> int:
    for r in ruleset.rules:
        if r.group == f["group"] and r.id == f["rule"]:
            return r.order
    return 0


def fails(result: dict, threshold: str | None) -> bool:
    """True when any finding is at or above *threshold* severity."""
    if not threshold:
        return False
    limit = SEVERITY_ORDER.index(threshold)
    return any(SEVERITY_ORDER.index(f["severity"]) <= limit for f in result["findings"])
