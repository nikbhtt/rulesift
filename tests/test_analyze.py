import json

from rulesift.analyze import analyze, fails
from rulesift.readers import RuleSet, load, read_aws_sg, read_azure_nsg

from .conftest import EXAMPLES
from .test_model import rule


def kinds(result, rid):
    return {f["kind"] for f in result["findings"] if f["rule"] == rid}


def test_deny_shadowed_by_earlier_allow_is_high():
    rs = RuleSet([rule("1", src="any", dst="10.0.0.5", ports="5432"),
                  rule("2", action="deny", src="any", dst="10.0.0.0/24", ports="5432", order=2)], True, "t")
    # rule 2 is wider than rule 1, so it is NOT shadowed
    assert "shadowed" not in kinds(analyze(rs), "2")
    rs = RuleSet([rule("1", dst="10.0.0.0/24", ports="5000-6000"),
                  rule("2", action="deny", dst="10.0.0.5", ports="5432", order=2)], True, "t")
    f = [x for x in analyze(rs)["findings"] if x["rule"] == "2"][0]
    assert f["kind"] == "shadowed" and f["severity"] == "high" and f["related"] == "1"


def test_order_field_not_file_position_decides():
    rs = RuleSet([rule("deny-ssh", action="deny", ports="22", order=10),
                  rule("allow-ssh", ports="22", src="10.0.0.0/8", order=20)], True, "t")
    res = analyze(rs)
    assert "shadowed" in kinds(res, "allow-ssh")
    assert next(f for f in res["findings"] if f["rule"] == "allow-ssh")["severity"] == "medium"


def test_duplicate_vs_redundant_and_dead_rules_not_rescored():
    rs = RuleSet([rule("1", src="10.0.0.0/8", ports="443"),
                  rule("2", src="10.0.0.0/8", ports="443", order=2),
                  rule("3", src="10.1.0.0/16", ports="443", order=3)], True, "t")
    for r in rs.rules:
        r.hits = 0 if r.id != "1" else 50
    res = analyze(rs)
    assert kinds(res, "2") == {"duplicate"} and kinds(res, "3") == {"redundant"}


def test_exposed_services_and_any_any():
    rs = RuleSet([rule("rdp", ports="3389"), rule("vpc-db", src="10.0.0.0/8", ports="5432", order=2),
                  rule("office-ssh", src="198.51.100.0/24", ports="22", order=3),
                  rule("snmp-tcp", ports="161", order=4),
                  rule("open", proto="any", order=5)], True, "t")
    res = analyze(rs)
    sev = {f["rule"]: f["severity"] for f in res["findings"] if f["kind"] in ("exposed_service", "allow_any_any")}
    assert sev == {"rdp": "critical", "office-ssh": "medium", "open": "critical"}  # SNMP is UDP, db is internal


def test_unordered_groups_flag_only_one_of_identical_pair():
    rs = RuleSet([rule("a", ports="443"), rule("b", ports="443", order=2)], False, "t")
    res = analyze(rs)
    assert [f["rule"] for f in res["findings"] if f["kind"] == "duplicate"] == ["b"]


def test_edge_firewall_example_end_to_end():
    rs = load(EXAMPLES / "edge_firewall.csv")
    res = analyze(rs)
    assert res["rules"] == 25 and len(res["issues"]) == 1 and res["issues"][0]["line"] == 23
    assert res["by_severity"]["critical"] == 4 and res["by_severity"]["high"] == 3
    assert kinds(res, "11") == {"shadowed"} and kinds(res, "26") == {"shadowed"}
    assert kinds(res, "7") == {"duplicate"} and kinds(res, "15") == {"disabled"}
    assert fails(res, "high") and not fails({"findings": []}, "low")


def test_aws_reader_splits_cidrs_and_notes_group_refs():
    data = json.loads((EXAMPLES / "aws_security_groups.json").read_text())
    rs = read_aws_sg(data)
    assert not rs.ordered and len(rs.rules) == 8
    assert any("group-to-group" in n for n in rs.notes)
    res = analyze(rs)
    assert kinds(res, "in2.2") == {"redundant"} and "exposed_service" in kinds(res, "in2.1")


def test_azure_priority_and_service_tags():
    data = json.loads((EXAMPLES / "azure_nsg.json").read_text())
    data["properties"]["securityRules"].reverse()  # file order must not matter
    rs = read_azure_nsg(data)
    res = analyze(rs)
    assert kinds(res, "Deny-SSH-Internet") == {"shadowed"}
    assert [i["rule"] for i in res["issues"]] == ["Allow-Monitoring"]
    assert kinds(res, "Allow-RDP-VNet") == set()
