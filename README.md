# rulesift

[![CI](https://github.com/nikbhtt/rulesift/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/rulesift/actions/workflows/ci.yml)

Review exported firewall rules the way an auditor would: find rules that never apply, rules that duplicate others, rules that open too much, and admin or database ports that the internet can reach. Works on a generic CSV export, AWS security groups and Azure NSGs. Pure Python, no dependencies.

## The problem

Firewall rule bases grow for years. Temporary rules stay, a "block" is added below an older "allow" and never fires, someone opens 8000-9999 for one app, and RDP ends up reachable from anywhere. Clean-up reviews are usually done by eye in a spreadsheet, which misses exactly these cases because they depend on rule order and on one rule's addresses and ports containing another's.

## What it finds

| Finding | Severity | Meaning |
|---|---|---|
| `shadowed` (a deny) | high | An earlier allow already matches all of this traffic, so the block you meant never happens |
| `shadowed` (an allow) | medium | An earlier deny matches all of it first; the rule is dead |
| `duplicate` / `redundant` | low | Same match as, or fully inside, an earlier rule with the same action |
| `allow_any_any` | critical | Every protocol and port, from anywhere to anywhere |
| `exposed_service` | critical / medium | SSH, RDP, SMB, databases, Docker API, Kubelet and similar ports reachable from the whole internet (critical) or from specific public ranges (medium) |
| `broad_ports` | high / medium | 1,000 or more ports open to public sources |
| `open_egress` | low | All outbound traffic allowed |
| `unused` | low | Hit count 0 in the export period (when the export has hit counts) |
| `disabled` | info | Disabled rules worth deleting |

Rows that cannot be read (bad CIDR, unknown action, unsupported service tag, duplicate rule id) are listed with their line number instead of being skipped silently.

## Quick start

```bash
pip install -e ".[dev]"
rulesift check examples/edge_firewall.csv --out out --fail-on high
rulesift check examples/aws_security_groups.json      # aws ec2 describe-security-groups output
rulesift check examples/azure_nsg.json                # NSG ARM JSON or `az network nsg rule list`
```

`--out` writes `firewall_review.md`, `findings.csv` and `findings.json`. `--fail-on high` exits with code 1 when any finding is high or critical, so it can gate a change pipeline. Exit code 2 means the export could not be read.

CSV headers are matched by common names (Rule ID, Action/Access/Policy, Source, Destination, Port/Service, Priority/Order, Enabled, Hit Count, Group). Anything else can be mapped:

```bash
rulesift check export.csv --map action=Verdict --map src="From Net" --map dst="To Net" --map ports=Svc
```

A port column like `tcp/443` also sets the protocol.

## Example

The bundled `examples/edge_firewall.csv` is a synthetic 26-row edge firewall export. rulesift reads 25 rules, reports the one row with a bad CIDR, and finds 4 critical, 3 high and 1 medium issue, including:

- rule 11 "block-db-internet" never applies because rule 10 already allows PostgreSQL from anywhere;
- rule 26, the default deny, never applies because a forgotten "vendor-test" allow-any-any sits above it;
- rule 12 opens 2,000 ports to the internet, which includes Elasticsearch on 9200.

## Design choices

- **Exact set arithmetic.** Addresses are collapsed CIDR sets (IPv4 and IPv6 kept apart, so `0.0.0.0/0` does not cover `::/0`) and ports are merged ranges. A rule covers another only if protocol, direction, sources, destinations and ports all contain it.
- **Order comes from the export.** Priority or order columns decide evaluation order, not the row position. AWS security groups are treated as unordered allow lists, so only redundancy applies there.
- **Dead rules are not scored twice.** A shadowed or duplicate rule is not also reported as exposed or unused, which keeps the list focused on what to change.
- **Internet means public address space.** A source is "internet" if any part of it is outside RFC 1918, CGNAT, loopback and link-local ranges.
- **Defensive only.** It reads exports of rules you own. It never connects to devices or scans hosts.

## Limits

- A rule covered only by the union of several earlier rules is not reported as shadowed (single-rule coverage only).
- Partial overlaps between allow and deny rules are not reported.
- AWS group-to-group references and Azure service tags other than Internet, VirtualNetwork and AzureLoadBalancer are listed as notes or unreadable rows rather than guessed.

## Tests

```bash
pytest -q
```

20 tests cover the address and port set maths, shadowing by order field, duplicate vs redundant, exposure severity, the AWS and Azure readers, column mapping and the CLI gate. CI runs them on Python 3.10 and 3.12.

Open-source demo project, built from scratch on synthetic data. MIT licence.
