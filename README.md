# home-security-lab

An SSH honeypot in the cloud, and a pipeline that turns what attackers do there into tagged, explainable incidents.

Anything listening on port 22 of a public IP gets attacked within hours: password guessing, then scripts that add SSH keys, kill rival miners and download botnet malware. This project catches those sessions in a fake shell (Cowrie), and turns each one into an incident: what was tried, which MITRE ATT&CK techniques that matches, what was downloaded (hash only, never run), and whether it's part of a campaign seen before.

**Status:** in progress. The infrastructure is written and checked in CI (not deployed yet); the pipeline reads Cowrie logs into sessions, tags them with MITRE ATT&CK techniques by rule (each with its evidence), groups campaigns, and writes a publishable report with no attacker addresses in it.

## Planned

- Cowrie on a small AWS VM in its own VPC, with no admin port open (SSM only) and no way to send attacks back out
- A Python pipeline: sessions, commands, ATT&CK tags by rule, download hashes, campaigns by shared commands and keys
- Summaries from templates (done); a local model later, behind the same checks
- A dashboard of attack volume, top techniques and campaigns, with attacker IPs never published raw

## Quick start

```bash
uv sync
make lint test

# Fetch the shipped logs from the bucket into data/ (AWS CLI, your profile; never deletes)
uv run honeylab pull --profile <your-profile>

# Summarise the sessions in Cowrie logs (plain or .gz, files or folders).
# Attacker IPs are never printed.
uv run honeylab sessions data/ --list

# One session in full, with each ATT&CK technique and the evidence behind it
uv run honeylab show a1b2c3 data/

# A sentence or two per session, newest last
uv run honeylab summaries data/

# Downloaded files by hash, and sessions grouped into campaigns
uv run honeylab downloads data/
uv run honeylab campaigns data/
uv run honeylab campaigns data/ --id S-1a2b3c4d

# Where attacks come from, by network or country (needs the table below)
uv run honeylab sources data/
uv run honeylab sources data/ --by country
```

`honeylab sources` looks addresses up offline in iptoasn.com's public-domain table, so no attacker address is ever sent to a lookup service. Download `ip2asn-combined.tsv.gz` from https://iptoasn.com into `data/` (git-ignored), or point `--table` or `$HONEYLAB_ASN_TABLE` at it.

## The report

```bash
uv run honeylab report data/ -o report/            # add --table for networks and countries
```

Writes `report/index.html`, one self-contained page (no scripts, nothing loaded from elsewhere), and `report/report.json` with the same counts. It shows sessions per day, ATT&CK techniques, the credentials tried, campaigns, file hashes and, with the table, networks and countries. Before writing, both files go through the address guard; if a live IP address would be in either, nothing is written.

See [docs/sample-report.html](docs/sample-report.html), built from synthetic logs (documentation addresses only) by `make sample`; a test keeps it in step with the code.

No command prints an attacker's address. URLs and addresses inside commands are defanged (`hxxp://198.51.100[.]20/x86`), and a test runs every command over logs full of addresses and fails if a live one reaches the output.

## Summaries

`honeylab summaries` and `honeylab show` describe each session in plain words, from fixed templates:

```
a1b2c3d4e5f6  SSH session on 2026-11-30 at 10:00 UTC, 9s. It tried 3 logins as "root"; got in as "root". It ran 3 commands. It fetched or sent 1 file from "198.51.100[.]20". ATT&CK: T1078 Valid Accounts; T1082 System Information Discovery; T1098.004 Account Manipulation: SSH Authorized Keys; T1105 Ingress Tool Transfer; T1110.001 Brute Force: Password Guessing.
```

A summariser only ever sees an `Incident`: counts, ids and defanged names, with no source address in it. Anything with a `name` and a `summarise(incident)` method can stand in for the templates (a local model, later). Its output is treated as untrusted: it's used only if it has no live address, no control characters, at most 800 characters, and no ATT&CK id or file hash that isn't in the incident. Otherwise the template summary is used and the reason is kept.

Those checks catch leaks and made-up ids. They don't catch a summary that is wrong in plain words, so a model's output would still need reading by a person.

## Deploying

See [docs/DEPLOY.md](docs/DEPLOY.md): permissions, apply, checks, and destroy, with costs (about $10.50 a month while running).

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

MIT
