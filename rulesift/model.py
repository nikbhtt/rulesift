"""Normalised firewall rule model: address sets, port sets and rules."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

ANY_V4 = ipaddress.ip_network("0.0.0.0/0")
ANY_V6 = ipaddress.ip_network("::/0")
ANY_WORDS = {"any", "*", "all", "internet", ""}

# Address space that is not reachable from the internet. A source made only
# of these ranges is treated as internal.
NON_PUBLIC = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
        "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128",
    )
]

PROTOCOLS = {"tcp", "udp", "icmp", "any"}
PROTO_ALIASES = {"-1": "any", "*": "any", "all": "any", "ip": "any", "6": "tcp", "17": "udp", "1": "icmp",
                 "icmpv6": "icmp", "58": "icmp"}


class RuleError(ValueError):
    """Raised when a rule field cannot be parsed."""


def _collapse(nets: Iterable[Network]) -> tuple[Network, ...]:
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    out: list[Network] = []
    out += list(ipaddress.collapse_addresses(v4)) if v4 else []
    out += list(ipaddress.collapse_addresses(v6)) if v6 else []
    return tuple(out)


@dataclass(frozen=True)
class AddressSet:
    nets: tuple[Network, ...]

    @classmethod
    def parse(cls, text: str | Iterable[str]) -> "AddressSet":
        parts = _split(text)
        if not parts or any(p.lower() in ANY_WORDS for p in parts):
            return cls((ANY_V4, ANY_V6))
        nets = []
        for p in parts:
            if p.lower() == "::/0":
                nets.append(ANY_V6)
                continue
            try:
                nets.append(ipaddress.ip_network(p, strict=False))
            except ValueError as exc:
                raise RuleError(f"not an IP address or CIDR: {p!r}") from exc
        return cls(_collapse(nets))

    @property
    def is_any(self) -> bool:
        return ANY_V4 in self.nets or ANY_V6 in self.nets

    def covers(self, other: "AddressSet") -> bool:
        """True when every address in *other* is also in this set."""
        return all(any(n.version == m.version and n.subnet_of(m) for m in self.nets) for n in other.nets)

    def is_internet(self) -> bool:
        """True when any part of the set is public (routable from the internet)."""
        for n in self.nets:
            if not any(n.version == p.version and n.subnet_of(p) for p in NON_PUBLIC):
                return True
        return False

    def size(self) -> int:
        return sum(n.num_addresses for n in self.nets if n.version == 4)

    def __str__(self) -> str:
        if ANY_V4 in self.nets and ANY_V6 in self.nets:
            return "any"
        return ",".join(str(n) for n in self.nets)


@dataclass(frozen=True)
class PortSet:
    ranges: tuple[tuple[int, int], ...]  # inclusive; (0, 65535) means all ports

    @classmethod
    def parse(cls, text: str | Iterable[str]) -> "PortSet":
        parts = _split(text)
        if not parts or any(p.lower() in ("any", "*", "all", "-1", "0-65535") for p in parts):
            return cls(((0, 65535),))
        ranges = []
        for p in parts:
            lo, _, hi = p.partition("-")
            try:
                a, b = int(lo), int(hi or lo)
            except ValueError as exc:
                raise RuleError(f"not a port or port range: {p!r}") from exc
            if not (0 <= a <= b <= 65535):
                raise RuleError(f"port out of range: {p!r}")
            ranges.append((a, b))
        return cls(_merge(ranges))

    @property
    def is_any(self) -> bool:
        return self.ranges == ((0, 65535),)

    def count(self) -> int:
        return sum(b - a + 1 for a, b in self.ranges)

    def covers(self, other: "PortSet") -> bool:
        return all(any(a <= c and d <= b for a, b in self.ranges) for c, d in other.ranges)

    def contains(self, port: int) -> bool:
        return any(a <= port <= b for a, b in self.ranges)

    def __str__(self) -> str:
        if self.is_any:
            return "any"
        return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in self.ranges)


def _merge(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    out: list[list[int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return tuple((a, b) for a, b in out)


def _split(text: str | Iterable[str]) -> list[str]:
    if isinstance(text, str):
        raw = text.replace(";", ",").replace(" ", ",").split(",")
    else:
        raw = [str(t) for t in text]
    return [p.strip() for p in raw if p and p.strip()]


def parse_protocol(text: str) -> str:
    p = (text or "any").strip().lower()
    p = PROTO_ALIASES.get(p, p)
    if p not in PROTOCOLS:
        raise RuleError(f"unknown protocol: {text!r}")
    return p


@dataclass
class Rule:
    id: str
    action: str            # "allow" or "deny"
    direction: str         # "in" or "out"
    protocol: str
    src: AddressSet
    dst: AddressSet
    ports: PortSet
    order: int
    group: str = "default"  # rule set / security group / NSG name
    enabled: bool = True
    name: str = ""
    hits: int | None = None
    source_line: int | None = None
    extra: dict = field(default_factory=dict)

    def covers(self, other: "Rule") -> bool:
        """True when every packet matched by *other* is also matched by this rule."""
        if self.direction != other.direction:
            return False
        if self.protocol != "any" and self.protocol != other.protocol:
            return False
        if not (self.src.covers(other.src) and self.dst.covers(other.dst)):
            return False
        # ICMP has no ports, so a port list on an ICMP rule restricts nothing
        if other.protocol == "icmp":
            return self.protocol == "icmp" or self.ports.is_any
        return self.ports.covers(other.ports)

    def same_match(self, other: "Rule") -> bool:
        return (self.direction, self.protocol, self.src, self.dst, self.ports) == (
            other.direction, other.protocol, other.src, other.dst, other.ports)

    def label(self) -> str:
        return f"{self.group}/{self.id}" if self.group != "default" else self.id

    def describe(self) -> str:
        return (f"{self.action} {self.direction} {self.protocol} from {self.src} to {self.dst} "
                f"port {self.ports}")
