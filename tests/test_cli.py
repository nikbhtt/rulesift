import csv
import json

from rulesift.cli import main

from .conftest import EXAMPLES


def test_cli_writes_reports_and_gates(tmp_path, capsys):
    code = main(["check", str(EXAMPLES / "edge_firewall.csv"), "--out", str(tmp_path), "--fail-on", "critical"])
    assert code == 1
    md = (tmp_path / "firewall_review.md").read_text()
    assert "Score 0/100" in md and "| 23 | 22 |" in md
    rows = list(csv.DictReader((tmp_path / "findings.csv").open()))
    assert rows[0]["severity"] == "critical"
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["rules"] == 25


def test_cli_passes_without_gate_and_maps_columns(tmp_path, capsys):
    src = tmp_path / "custom.csv"
    src.write_text("Seq,Verdict,From Net,To Net,Svc\n1,permit,10.0.0.0/8,10.0.1.5,tcp/443\n"
                   "2,permit,10.0.0.0/8,10.0.1.5,tcp/443\n")
    code = main(["check", str(src), "--map", "action=Verdict", "--map", "src=From Net",
                 "--map", "dst=To Net", "--map", "ports=Svc"])
    out = capsys.readouterr().out
    assert code == 0 and "duplicate" in out and "Same match and action as rule 1" in out


def test_cli_reports_missing_columns(tmp_path, capsys):
    src = tmp_path / "bad.csv"
    src.write_text("a,b\n1,2\n")
    assert main(["check", str(src)]) == 2
    assert "missing column" in capsys.readouterr().err
