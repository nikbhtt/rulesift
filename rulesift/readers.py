"""Read firewall rule exports: generic CSV, AWS security groups and Azure NSGs."""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path

from .model import AddressSet, PortSet, Rule, RuleError, parse_protocol

HEADER_ALIASES = {
    "id": ["id", "rule_id", "rule", "number", "#", "rule_number"],
    "name": ["name", "rule_name", "description", "comment"],
    "action": ["action", "access", "policy", "permission", "decision"],
    "direction": ["direction", "dir", "traffic_direction"],
    "protocol": ["protocol", "proto", "ip_protocol"],
    "src": ["source", "src", "source_address", "src_ip", "source_ip", "from", "source_cidr"],
    "dst": ["destination", "dst", "destination_address", "dst_ip", "destination_ip", "to", "dest"],
    "ports": ["port", "ports", "dst_port", "destination_port", "dport", "service", "destination_ports"],
    "order": ["order", "priority", "position", "seq", "sequence"],
    "enabled": ["enabled", "status", "state"],
    "hits": ["hits", "hit_count", "hitcount", "hit_counter"],
    "group": ["group", "rule_set", "ruleset", "acl", "policy_name", "zone_pair"],
}

ALLOW_WORDS = {"allow", "accept", "permit", "pass", "allowed"}
DENY_WORDS = {"deny", "drop", "reject", "block", "denied"}
OFF_WORDS = {"disabled", "false", "no", "off", "0", "inactive"}

# Azure service tags we can translate to addresses. "VirtualNetwork" is
# approximated by the private ranges; the report says so.
AZURE_TAGS = {
    "internet": "any",
    "*": "any",
    "any": "any",
    "virtualnetwork": "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    "azureloadbalancer": "168.63.129.16/32",
}


@dataclass
class RuleSet:
    rules: list[Rule]
    ordered: bool                      # True: first match wins (order matters)
    source: str
    issues: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _norm(h: str) -> str:
    return h.strip().lower().replace(" ", "_").replace("-", "_")


def _action(text: str) -> str:
    t = (text or "").strip().lower()
    if t in ALLOW_WORDS:
        return "allow"
    if t in DENY_WORDS:
        return "deny"
    raise RuleError(f"unknown action: {text!r}")


def _direction(text: str) -> str:
    t = (text or "in").strip().lower()
    if t in ("in", "inbound", "ingress", ""):
        return "in"
    if t in ("out", "outbound", "egress"):
        return "out"
    raise RuleError(f"unknown direction: {text!r}")


def read_csv(path: str | Path, mapping: dict[str, str] | None = None) -> RuleSet:
    path = Path(path)
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        headers = {_norm(h): h for h in (reader.fieldnames or [])}
        cols: dict[str, str] = {}
        for key, aliases in HEADER_ALIASES.items():
            for a in aliases:
                if a in headers:
                    cols[key] = headers[a]
                    break
        for key, col in (mapping or {}).items():
            cols[key] = col
        missing = [k for k in ("action", "src", "dst") if k not in cols]
        if missing:
            raise RuleError(f"{path.name}: missing column(s) {', '.join(missing)}; use --map to name them")
        rules, issues, seen = [], [], set()
        for idx, row in enumerate(reader):
            line = idx + 2
            get = lambda k, d="": (row.get(cols[k]) or d).strip() if k in cols else d  # noqa: E731
            rid = get("id") or str(idx + 1)
            try:
                if rid in seen:
                    raise RuleError(f"duplicate rule id {rid!r}")
                proto_text, ports_text = get("protocol"), get("ports")
                if "/" in ports_text and not proto_text:  # e.g. "tcp/443"
                    proto_text, _, ports_text = ports_text.partition("/")
                protocol = parse_protocol(proto_text or "any")
                order_text = get("order")
                rule = Rule(
                    id=rid,
                    name=get("name"),
                    action=_action(get("action")),
                    direction=_direction(get("direction")),
                    protocol=protocol,
                    src=AddressSet.parse(get("src")),
                    dst=AddressSet.parse(get("dst")),
                    ports=PortSet.parse("any" if protocol == "icmp" else ports_text),
                    order=int(order_text) if order_text else idx + 1,
                    group=get("group") or "default",
                    enabled=get("enabled", "true").lower() not in OFF_WORDS,
                    hits=int(get("hits")) if get("hits") else None,
                    source_line=line,
                )
            except (RuleError, ValueError) as exc:
                issues.append({"line": line, "rule": rid, "problem": str(exc)})
                continue
            seen.add(rid)
            rules.append(rule)
    return RuleSet(rules, ordered=True, source=path.name, issues=issues)


def read_aws_sg(data: dict, source: str = "aws") -> RuleSet:
    """Read `aws ec2 describe-security-groups` output. Security groups are
    allow-only and unordered: a packet is allowed if any rule matches."""
    rules, issues, notes = [], [], []
    for sg in data.get("SecurityGroups", []):
        gid = sg.get("GroupId") or sg.get("GroupName") or "sg"
        for direction, key in (("in", "IpPermissions"), ("out", "IpPermissionsEgress")):
            for p_idx, perm in enumerate(sg.get(key, [])):
                try:
                    protocol = parse_protocol(str(perm.get("IpProtocol", "-1")))
                    lo, hi = perm.get("FromPort"), perm.get("ToPort")
                    if protocol in ("any", "icmp") or lo in (None, -1):
                        ports = PortSet.parse("any")
                    else:
                        ports = PortSet.parse(f"{lo}-{hi}")
                except RuleError as exc:
                    issues.append({"line": None, "rule": f"{gid}:{direction}{p_idx + 1}", "problem": str(exc)})
                    continue
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
                cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                for pair in perm.get("UserIdGroupPairs", []):
                    notes.append(f"{gid}: rule {direction}{p_idx + 1} references group "
                                 f"{pair.get('GroupId')}; group-to-group rules are not analysed")
                for c_idx, cidr in enumerate(c for c in cidrs if c):
                    peer = AddressSet.parse(cidr)
                    rules.append(Rule(
                        id=f"{direction}{p_idx + 1}.{c_idx + 1}", action="allow", direction=direction,
                        protocol=protocol, src=peer if direction == "in" else AddressSet.parse("any"),
                        dst=AddressSet.parse("any") if direction == "in" else peer, ports=ports,
                        order=len(rules) + 1, group=gid, name=sg.get("GroupName", ""),
                    ))
    return RuleSet(rules, ordered=False, source=source, issues=issues, notes=notes)


def _azure_addr(single: str | None, many: list | None) -> str:
    items = list(many or []) or ([single] if single else [])
    out = []
    for it in items:
        tag = AZURE_TAGS.get(str(it).strip().lower())
        if tag is None and not any(ch.isdigit() for ch in str(it)):
            raise RuleError(f"service tag {it!r} is not supported")
        out.append(tag or str(it))
    return ",".join(out) or "any"


def read_azure_nsg(data, source: str = "azure") -> RuleSet:
    """Read an Azure NSG (ARM JSON) or `az network nsg rule list` output.
    Lower priority numbers are evaluated first."""
    if isinstance(data, list):
        groups = [("nsg", data)]
    else:
        props = data.get("properties", data)
        groups = [(data.get("name", "nsg"), props.get("securityRules", []))]
    rules, issues, notes = [], [], []
    for gname, items in groups:
        for item in items:
            p = item.get("properties", item)
            rid = item.get("name", "?")
            try:
                protocol = parse_protocol(str(p.get("protocol", "*")))
                rule = Rule(
                    id=rid, name=rid, action=_action(p.get("access", "")),
                    direction=_direction(p.get("direction", "")), protocol=protocol,
                    src=AddressSet.parse(_azure_addr(p.get("sourceAddressPrefix"), p.get("sourceAddressPrefixes"))),
                    dst=AddressSet.parse(_azure_addr(p.get("destinationAddressPrefix"),
                                                     p.get("destinationAddressPrefixes"))),
                    ports=PortSet.parse("any" if protocol == "icmp" else
                                        (p.get("destinationPortRanges") or p.get("destinationPortRange") or "*")),
                    order=int(p.get("priority", 0)), group=gname,
                )
            except (RuleError, ValueError) as exc:
                issues.append({"line": None, "rule": rid, "problem": str(exc)})
                continue
            rules.append(rule)
    if any("VirtualNetwork" in json.dumps(g[1]) for g in groups):
        notes.append("The VirtualNetwork tag is read as the private ranges (10/8, 172.16/12, 192.168/16).")
    return RuleSet(rules, ordered=True, source=source, issues=issues, notes=notes)


def load(path: str | Path, fmt: str = "auto", mapping: dict[str, str] | None = None) -> RuleSet:
    path = Path(path)
    if fmt == "auto":
        if path.suffix.lower() == ".csv":
            fmt = "csv"
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
            fmt = "aws" if isinstance(data, dict) and "SecurityGroups" in data else "azure"
    if fmt == "csv":
        return read_csv(path, mapping)
    data = json.loads(path.read_text(encoding="utf-8"))
    if fmt == "aws":
        return read_aws_sg(data, path.name)
    if fmt == "azure":
        return read_azure_nsg(data, path.name)
    raise RuleError(f"unknown format: {fmt}")
