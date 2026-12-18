import pytest

from rulesift.model import AddressSet, PortSet, Rule, RuleError, parse_protocol


def rule(rid, action="allow", proto="tcp", src="any", dst="any", ports="any", order=1, direction="in"):
    return Rule(id=rid, action=action, direction=direction, protocol=proto, src=AddressSet.parse(src),
                dst=AddressSet.parse(dst), ports=PortSet.parse("any" if proto == "icmp" else ports), order=order)


def test_address_cover_and_collapse():
    wide = AddressSet.parse("10.0.0.0/8")
    assert wide.covers(AddressSet.parse("10.1.2.0/24, 10.9.9.9"))
    assert not wide.covers(AddressSet.parse("10.0.0.0/8,192.168.1.0/24"))
    # two adjacent /25s collapse to one /24
    assert str(AddressSet.parse("192.168.1.0/25;192.168.1.128/25")) == "192.168.1.0/24"


def test_ipv4_any_does_not_cover_ipv6():
    v4 = AddressSet.parse("0.0.0.0/0")
    assert v4.is_any and not v4.covers(AddressSet.parse("::/0"))
    assert AddressSet.parse("any").covers(AddressSet.parse("2001:db8::/32"))


def test_internet_detection():
    assert not AddressSet.parse("10.0.0.0/8,192.168.0.0/16,100.64.0.0/10").is_internet()
    assert AddressSet.parse("198.51.100.0/24").is_internet()
    assert AddressSet.parse("10.0.0.0/7").is_internet()  # 11.0.0.0/8 is public


def test_port_sets_merge_and_cover():
    p = PortSet.parse("80, 443, 8000-8080, 8081")
    assert p.ranges == ((80, 80), (443, 443), (8000, 8081))
    assert p.covers(PortSet.parse("8010-8020"))
    assert not p.covers(PortSet.parse("22"))
    assert PortSet.parse("*").is_any and PortSet.parse("any").count() == 65536


@pytest.mark.parametrize("bad", ["70000", "ssh", "90-80"])
def test_bad_ports_raise(bad):
    with pytest.raises(RuleError):
        PortSet.parse(bad)


def test_protocol_aliases():
    assert parse_protocol("-1") == "any" and parse_protocol("6") == "tcp" and parse_protocol("UDP") == "udp"
    with pytest.raises(RuleError):
        parse_protocol("gre")


def test_rule_cover_respects_protocol_direction_and_icmp():
    assert rule("a", proto="any").covers(rule("b", proto="udp", ports="53"))
    assert not rule("a", proto="tcp").covers(rule("b", proto="udp", ports="53"))
    assert not rule("a").covers(rule("b", direction="out"))
    assert rule("a", proto="icmp").covers(rule("b", proto="icmp", dst="10.0.0.1"))
    # an any-protocol rule limited to port 443 does not swallow ICMP
    assert not rule("a", proto="any", ports="443").covers(rule("b", proto="icmp"))
